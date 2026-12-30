# Changelog

All notable changes to N0xis are recorded here. Versions follow
[Semantic Versioning](https://semver.org); dates are ISO-8601.

## [Unreleased]

## [0.3.11] — 2026-12-30

**Read this first: what is better, what to check again, and what is still known to be false.** This release is about
what 0.3.10 said was still false, and about what a stricter measurement found beside it.

**How it was measured.** Each printed function is compiled as it stands and run beside the original on the same inputs; it counts where
everything it returns and writes is the same. The program that does this forgave a text more than C does until now (a whole register taken for
a number, an argument the text does not have). It no longer does, and both versions below are measured by the stricter one: the 1 758 and
1 159 published for 0.3.10 were too good.

| | 0.3.10 | 0.3.11 |
|---|---|---|
| Seven open-source C programs, `-O0 -O2 -O3`, read while defects were being fixed | 1 749 of 1 781 | 1 762 |
| The same programs, `-O1 -Os`, only counted | 1 153 of 1 190 | 1 172 |
| 180 functions from two generators, in four builds each: first run on the finished code | 492 of 720 | 710 |
| 966 more from the same generators, whose faults were then fixed | 2 734 of 3 864 | 3 793 |

The generators write what the open-source programs have little of: narrow and signed arithmetic, floating numbers, arrays of the frame,
loops that hand several values on. That is where 0.3.10 was wrong without a word: 1 179 of those 4 584 texts, 24 now. All 24 are of one
kind, the function that gives back a floating number it was given, untouched. By size, both generators together:

| Instructions in the generated function | right in 0.3.10 | right in 0.3.11 | wrong with no mark, 0.3.10 -> 0.3.11 |
|---|---|---|---|
| up to 20 | 2 017 of 2 474 | 2 445 | 410 -> 24 |
| 21 to 40 | 363 of 548 | 538 | 159 -> 0 |
| 41 to 80 | 325 of 512 | 508 | 175 -> 0 |
| 81 to 160 | 306 of 528 | 510 | 183 -> 0 |
| over 160 | 215 of 522 | 502 | 252 -> 0 |

**What these numbers do not show:** all is C for x86-64, built by GCC and clang. What a generator writes has loops, branches, arithmetic and arrays,
and little of what makes a real function long: calls of libraries, structures, strings. Of the real ones over 80 instructions 75 of 83 and 21 of 33 are right.
Nothing here is C++, Rust or a Windows program. They are counts and no proof.

**Check again what you concluded from 0.3.10 on:**
- a variable beside an array or a structure, and what a function was handed the address of: slots are put together, and
  a name you saved for one is shown on the slot it was given to;
- a condition after a store, `return c ? x : y;` made by a branch, a `switch` on a byte;
- a function that returns a floating number, and one that was said to return an integer and returns none;
- arithmetic wider or narrower than an `int`: shifts past 32 bits, `int` beside `long`, a comparison of a narrow value;
- the end of a loop over an array of the frame.

**Still false in this release.** Without a mark in the text:
- A function that returns a structure in two registers (Linux) prints only the first half.
- A structure whose address goes to another function, and of which the function itself reads or writes several fields, is
  still several variables: what the other function does to the second field, the text does not say.
- A structure passed by value on the stack prints in the call as its words, one argument each.
- A floating number whose bits an integer operation takes prints as the number, `xmm0.3 + -0x1`.
- A function that returns nothing may be said to return what it last worked out: 245 of 2 837 measured (411 in 0.3.10).
- A function that gives back the floating number it was given, untouched, prints as `void`: the bytes are the same.
- A parameter only the kernel reads is not said: `kill` prints as `kill(void)`.
- A C++ function's line is its name with its types, and does not say which register holds which parameter.
- `bindings list` misses a table held in data; `lua table` gives no text for the strings of a stock LuaJIT 2.1 unless it
  is told `--gcstr-len-off 0x14`; `function eh` does not read the compressed tables newer MSVC writes
  (`__CxxFrameHandler4`).

And with a mark, so you see that something is missing:
- The caller of such a two-register function shows `/*call-clobbered*/` where it reads the second half.
- The same stands where GCC kept a value in a register across a call to a function of the same file.
- `/*unknown*/` stands for the result of a function where the bytes do not say whether it has one.

Each is in `docs/verification/ledger.toml`, and a few rarer ones beside them, marked `false`.

**Bytes of the frame that are one object are one variable.** A slot was a variable for every offset, so sixteen bytes stored at one place and four read from the middle of them printed as two variables, `local_0 = xmm0; return local_8;`, and nothing said that the second is a part of the first. The same held for an array written at a computed index and read at constant ones, and for a structure a callee fills through its address: its fields were variables nothing sets. Each is now one variable of bytes, `uint8_t local_0[0x10];`, and every access to it says where and how wide, `*(uint32_t*)&local_0[0x8]`. A slot that meets no other prints as it did. A name saved for a slot that is now inside a larger variable is listed in `waiting_vars` and in the note, with why. Of 1 202 functions of a large MSVC program, the text declared variables that share bytes in 78 -> 0, and read 142 slots nothing in it sets, above an address it handed out, -> 1, the return address. 1 088 texts are as they were. Beside the objects the compiler states for those frames, 148 of 168 such variables lie inside one object, 3 reach into a second, 1 begins eight bytes below its object, 3 are where no object is stated, and 13 could not be placed.

**A variable whose address goes to another function is as long as the room it has.** An array a function only hands on, `char buf[256]; read(fd, buf, 256)`, was declared as one byte, `uint8_t local_50;`, and a structure of which it touches the first field as that field: as C, what the other function writes there went over the variables beside it. Such a variable now goes on to the next thing known in the frame: another slot, a register kept for the caller, the return address. So does an array indexed by a number nothing bounds. A field stored for the callee that is given the structure is in the structure: `s.b = 2; f(&s)` printed a `local_8 = 2` nothing reads. Where no more follows than aligns the next variable, a number stays a number. The length is what there is room for, and can be longer than the source's: two arrays side by side of which only the first is ever named are one, and the declaration says `only its address is used: this is the room up to the next variable`. In 1 202 functions of a large Windows program, of the variables whose address goes on and that begin where the compiler has an object, 456 -> 118 are shorter than it, 380 -> 612 as long, and 8 -> 116 longer, 105 of them by the bytes that align the next one. In 79 of the 118 the function takes the address of a second place of the object too, `f(&s, &s.buffer)`, and the text has two variables; in 16 it stores or reads a second field itself; in 23 only the last bytes are missing, and nothing shows them.

**The line that sets a frame pointer is gone where nothing reads it.** `rbp.1 = &local_0;` stood in functions whose frame pointer is put a constant away from the stack pointer, as MSVC does; each slot found through it has its own name.

**A block of stack of a size known only as the program runs is `alloca(size)`.** `alloca` and an array of variable length printed the block's address as arithmetic on a local, `&local_neg_20 - rax`, which as C is an address among the function's own variables. It is one statement now, `rsp.6 = alloca((n * 0x4 + 0xf) & -0x10)`, and what is passed or stored through it is written from there. The loops that touch each page of the block (GCC's `-fstack-clash-protection`, clang's) are no longer in the text. Without optimization, clang's end of the block kept in a variable is followed through it.

**A Windows function GCC built with a frame over a page has its frame.** Such a function calls a helper first that touches the pages, `mov eax,0x4e48; call probe; sub rsp,rax`. GCC's helper keeps the size on its own stack and puts it back, and the call was printed as one with a result: the frame had no size, its slots no place, and an argument the function was given in a register was `/*call-clobbered*/` after it. Whether a function is such a helper is now read off its code: it writes nothing but its own stack and the pages it touches, and gives back every register.

**A step from a typed pointer is bytes.** `add rdi, 0x10` on a parameter shown as `Item *rdi` printed `rdi + 0x10`, which in C is sixteen items, not sixteen bytes. It prints `(uint8_t*)rdi + 0x10` now, for a type the user set and for one the decompiler inferred (`struct_rcx_0 *rcx`) alike. A pointer under `&`, a shift or a product, which C does not have, says `(uint64_t)p`. In 1 202 functions of a large MSVC program 97 had such a line. Our own measurement did not see it: the reader that compiles the printed text took a parameter of an undefined structure for a number, where a step is as long as it says. It takes it for a pointer to a structure now.

**A function goes on after a system call.** On AArch64 `svc`, and on 32-bit x86 `int 0x80`, printed as `// int / abort`: the function ended there, and what follows stood under a note that nothing leads to it. It goes on now, with the call's result in `x0` or `eax`: in the 277 functions of an AArch64 C library that hold one, the text ended at the call in every one, and now in none; the three that still print an end hold a `brk` as well. On 32-bit ARM the function went on with `r0` as it was before the call, `return r0 + 5` of a parameter; it is the kernel's result now. Which registers the kernel read is still not said: `kill` prints as `kill(void)`.

**A byte written over what calls left prints as the byte, where different calls left it on different paths.** `mov dl, 1` after `if (c) a(); else b();` passed `((/*call-clobbered*/ & 0xffffffffffffff00) | 0x1)`: the rest of `rdx` is one call's leftover or the other's, nobody's value on any path. It passes `0x1` now, as it did where one call left it. Where some path brings a value the function was given, the rest of the register is that on it, and is still said. In 15 000 random functions of three large programs 131 printed it, and none does now.

**The exception tables GCC writes into a 64-bit Windows program are read.** `function eh` answered `regions: []` for a function of such a program that catches, and a `catch` in the text read what the call that threw had not returned: `v1`, or a parameter nobody passes. The table is the one an ELF has, kept in the function's unwind data. Its ranges and pads are listed now, and a pad is given `__exception_object()` and `__exception_selector()`. Against the labels in the compiler's own assembly, 15 of 15 ranges of a C++ file at `-O0` and `-O2`; by a second reader of the format, 3 575 of 3 575 in the C++ runtime's DLL and 45 537 of 45 537 in a Rust program. The block of an `__except`, which MSVC and clang write, is given `__exception_code()`, what `GetExceptionCode()` reads there. (0.3.10 said `function eh` finds no handler in a 64-bit PE. It was GCC's it did not find; MSVC's it did, all but those of the compressed `__CxxFrameHandler4`, which is still not read.)

**A function's rare branches are in its body in a program without names.** From `-O2` on GCC moves the branches it takes for rare (an error, what a `catch` does) away from their function and calls the part `<name>.cold`. By that name the body went on there. In a program stripped of its symbol table, as released ones are, it said `// (cjmp without resolved successors)`, and neither the condition nor what is done there. A part is its function's now where the unwind table states a frame at its first instruction, which nothing there has made, or where its code goes back into the function; so is one that only an exception enters. Checked against the names in programs that have them: of the 292 parts of a static C++ program 281 begin so, and none of its 4 559 functions. In 750 random functions of five system libraries, stripped as they are shipped, 119 lost a branch this way, 77 of them in one library's 150; none does now. Still so: a part that is entered before its function has made a frame, and never goes back, reads as a function of its own, `if (…) return sub_…(…);`, for nothing in the image tells it from one.

**`if (…) return other(…);` is said where the branch itself is the call.** A compiler ends a function by a conditional jump to another one (`test rdi,rdi; je other`), and that too was the comment about a jump. It is the call now, where the frame is given back by then.

**A place an exception comes to is not listed as a function.** With the marks for indirect jumps (`-fcf-protection`, which most Linux distributions build with) a compiler begins a landing pad with `endbr64` as it does a function, and `function discover` listed it as one. The exception table says what it is. In a system's C++ runtime 90 of 5 529 listed functions were such places, in a Qt library 249 of 14 829; none is listed now, and nothing else changed.

**A `double` nobody passes is no parameter.** GCC takes the upper half of a vector register through another one, `movhlps xmm1,xmm0`, whose own upper half stays where it was. That was read as a use of `xmm1`, and the function had a parameter `double xmm1`, as had the calls to it. The usual code that adds up the lanes of a vector does so. Of the 54 functions with that instruction in 16 open-source libraries built by GCC at `-O2`, none takes a floating number, by their debug information; 24 were printed with such parameters, one of them with eight, and none is now.

**A listed part of a function says that it is one.** `function discover` lists the parts the unwind table states, for the table lists them like functions; such a row has `part_of_a_function: true` now, and an answer about its address says so.

**A `double` a call gives is the result where something else is done as well.** `double s = g(p); if (c) s += 1.5; return s;` was `void f(…)`, with a `g(p);` and a sum nobody took: a number was looked for that the function makes on every way to its `ret`, and on one of them a call makes it. So was a function that checks its stack's guard after the call, as most distributions build everything, or that keeps the number on its stack over another call. They return it now. Where one way makes the number from an integer, the integer was the result, `uint64_t`; it is the number. Of the 62 functions of 26 open-source projects (gcc `-O2` and `-O3`, clang `-Os`) whose debug information says that they return a floating number, 54 -> 60 say so. A function whose last call gives a `double` that it drops has the same bytes as one that returns it, and reads as returning it.

**One way back that leaves no result says there is none.** Where some way to a `ret` leaves in the result's register what the caller had there, or the check of the stack's guard, which a compiler makes in that register only when it is free, the function returns nothing. It was said to return what stood there on another way: what a call in the tail gives, or a number made for a store. Where another way makes a number for nothing but the `ret`, the two speak against each other, and the result is `/*unknown*/`. Of the 2 837 functions of the same projects that return nothing, and have no C++ name that would say it, the text says so for 845 -> 1 522, that it does not know for 1 581 -> 1 070, and still a result nobody returns for 411 -> 245. And `return a - counter;` with `counter` a variable of the thread was taken for such a check, and was `void`: the guard is at one place there, and only that is it.

**A function that returns a floating number returns it on every way back.** The convention gives a `double` or a `float` back in one register, whichever `ret` is reached. A function with several of them was read one way at a time: where the number was also stored on some way, converted, or handed back as it came, that way printed `return rax.1;`, an integer nobody made, beside `return xmm0.3;` on the others. A loop that adds up a number read as `void` for the like reason. One way that makes a number for nothing but its `ret` now says it for all. Where every way leaves a number that something else reads as well, `*p = x + 1.0;` and nothing more, or the same with `return`, the code is one and the same, and the result is `/*unknown*/`. In a set of functions with several ways back written for this, printed bodies run beside the source, gcc and clang on x86-64, 45 -> 182 of 182 do the same.

**A choice between two values the function was given keeps its condition.** `return c ? x : y;`, compiled to a branch and one move, printed `return y;`: the text gave both parameters one name where they meet, as if they were one variable from the start. The compilers mostly use a conditional move there, which printed right. Integers and floating numbers alike, and in 0.3.9 as in 0.3.10.

**A condition on memory is what it was before the memory was written.** `cmp dword [rdi], 5; mov dword [rdi], 7; je`, as a compiler writes `if (p->state == 5)` after a store it moved up, printed the store and then `if (*(uint32_t*)rdi == 0x5)`, which reads the seven: never true. The condition is worked out where the compare stands now, `cond.1 = (*(uint32_t*)rdi == 0x5);`, and the branch asks `if (cond.1)`; so does what else reads the flags, a `sete`, a `cmov`, an `sbb`. Where nothing on the way may write there, the condition stays in its branch. All versions before did this.

**One of two numbers handed on is a parameter.** `return g(c ? x : y);` of two `double`s, compiled to a branch, had neither in its own line, and the call was `g(/*no value on any path*/)`.

**What a loop hands to its next round is handed over at once.** `a, b = b, a + b` is two assignments in C, and the one that reads `b` has to come first. The text wrote them in the order it found them: a loop that keeps the value of the round before gave the one of this round, one too far, and two that change places became one. The one that is read is written last now, and where each reads the other, one is kept under a name of its own first. Of 4 125 functions of open-source libraries built by GCC with `-O2`, 49 had such a loop. All versions before did this.

**A variable declared with a sign is read with it.** A slot of the frame some comparison reads as signed is declared `int64_t`, and `local_8 >> 0x3` or an unsigned `local_8 < 0x5` beside it, said as for a `uint64_t`, was a signed one to C. It is `(uint64_t)local_8 >> 0x3` now, and a comparison that is signed needs no cast.

**A result is not said to be a byte where another way returns all 64 bits.** `mov rax,rsi; ret` on one way and `setl al; ret` on another was a function of type `uint8_t`, and its caller read one byte of the 64. A function of a byte moves 32 bits: one of the two ways returns nothing, or is never taken, and the bytes do not say which. The type is `/*unknown*/` now.

**What a function's callers do with its result says whether it has one.** `return ++*p;` and `++*p;` are the same code, and the function was `/*unknown*/` for both. A direct call to it anywhere in the image, after which the result's register is read, says that it returns the number. And one that passes on what its last call gives, where every caller writes over the register first, was said to return it; that is `/*unknown*/` now. The calls are found once an image, by their bytes. And a function that gets a block from `malloc`, writes to it and stores it nowhere returns it, or it would be lost; so does one that leaves what `strlen` gave and looks at it nowhere. Those were `/*unknown*/` too.

**What the machine computes in 64 bits, the text computes in 64 bits.** C computes in the type of the operands and in no less than an `int`, a processor in the whole register. `(uint32_t)rdi << 0x28`, `(0x1 << n) - 0x1` with `n` from 32 on, `0x4 >> n`, a choice between a value with a sign and one without, and `-0x80000000`, which C reads as the positive number, were other numbers as C than in the bytes. The last is so in 32 bits too where it is ordered: no `int` was greater than `-0x80000000`, and it is `-0x80000000LL` there now. Each says its width now, `(uint64_t)(uint32_t)rdi << 0x28`, where the two would differ, and nowhere else. And what `sar` leaves and `shr` shifts on, as in `x % 8` of a signed `x`, printed as `((int64_t)rax >> 0x3f) >> 0x3d`: the second shift too brings in the sign in C. It says `(uint64_t)` now. A minus and a `~` turn the whole register as well: `-(x / 3)` of 32 bits widened by zeros has no high ones in C, and is `-(uint64_t)((uint32_t)rdi / 0x3)` now. Of a set of shifts written for this, printed bodies run beside the source, gcc and clang on x86-64: 29 -> 69 of 69.

**A comparison says what it compares.** `cmp di, -1; je` printed `if ((uint16_t)rdi == -0x1)`, which is true of nothing in C; it is `== 0xffff` now. A value extended by its sign beside one extended by zeros, `(int32_t)rsi < (uint32_t)rdi`, is compared by C as two without a sign, and an unsigned order of two values with a sign by their signs: where that is not what the processor does, the text says how each side is read. Of a set of comparisons written for this: 444 -> 492 of 492; of choices between two values: 678 -> 792 of 792. Our own measurement did not see it: the reader that compiles the printed text had rules of its own for these, and took the text for what the bytes do. The rules are gone, and it reads a comparison of whole numbers as C does. So the counts published for earlier versions are of a reader that forgave this, and are too good.

**A `switch` says how much of the value it looks at.** `lea edx,[rbp-1]; cmp dl,6; movzx edx,dl` picks a case by one byte. It printed `switch ((uint32_t)rbp.1)`, with what stands above that byte in it; it is `switch ((uint8_t)rbp.1)` now, and a `case` below zero is the byte it is.

**A label stands once.** A short way out of a function is written at each place that takes it. Where a `goto` went there as well, every copy had its label, `block_75:` seven times in one function, and C takes one of a name.

**An array a loop goes over is one variable, and the loop ends where it does.** A compiler goes over an array of the frame with a pointer, and stops where the pointer is the address after the last element. That address was printed as one of a variable of its own, `while (v2 != &local_90)`: C puts that variable anywhere, and the loop, as C, wrote past its array and never stopped. It is `&local_10[0x80]` now, and all from where the pointer starts is one variable, also where the first elements are written before the loop, or one is read by itself after it. A pointer that goes down ends before the first element, `&local_10[-0x8]`. Where a loop counts, how often it goes round says how far the pointers and the indexes in it go; a mask or a remainder says it of an index, `x % 0xc`. Where nothing does, the array has the room there is up to the next variable, and its declaration says that this is a guess: `// nothing here bounds an index into it`. An index into a variable is said from that variable too, and not from the one the stack pointer is at. Of a set of functions written for this, whose loops go over an array of the frame: 6 -> 150 of 150.

**A division by a constant is a division in more of the forms compilers give it, and so is its remainder.** `x % 12` comes as `x - (x / 12) * 12`, with the product put together from shifts and sums; the text had those, and has `x % 0xc` now. So have the unsigned `x / 7`, whose multiplier needs 33 bits, a division of what was shifted to the right before it, for which clang takes a shorter multiplier, and the processor's own `div` and `idiv` of one word, which were `__udiv(0x0, x, 0xa, 0x20)`. Each is rewritten only where the two agree for every operand.

**Half of a division is no result.** `div` leaves the quotient in the result's register also where only the remainder is asked for; a function that stores the remainder and nothing else read as returning the quotient. So with the upper half of a product.

**A `float` that is only compared in an `if` is a `float`.** Its parameter was declared `double`: which of the two it is was looked for in the statements, and a branch's condition is in none. All versions before did this.

**A number a compiler puts into a register is written where it is read.** `sum(&own, 0x70)`, and not `rsi.1 = 0x70;` some lines above `sum(&own, rsi.1)`.

**What is reached from an address kept in a variable is in the variable the address is of.** A compiler keeps the address of a place in the frame in a register and goes both ways from it: `v = &local_8; v->field_neg_0x8 = 1;`, out of `local_8` as it was declared and over whatever C puts below it. The two are one variable now, and `v` is `&local_0[0x8]`.

**A block of memory filled or copied by one instruction is a statement.** `rep movs` and `rep stos`, which compilers write for `memcpy` and `memset` of many sizes, stood in the text as assembly, and what the registers held afterwards as unknown. They are `__rep_movsq(to, from, count)` and `__rep_stosd(to, value, count)` now, one element after another, upwards; the same without `rep` is the load and the store it is. Where such a copy is onto the function's own frame, the bytes it goes over are one variable. In a function that turns the direction (`std`) they stay assembly. Of a set of copies and fills written for this: 16 -> 102 of 104. A prefetch and `pause` are `__prefetcht0(p)` and `__pause()`.

**An export with a number and no name is an export.** `profile` counted the named ones alone: 362 of the 850 of one system library. It counts all, `unnamed_export_count` of them without a name, and lists such a one as `Ordinal<n>` with its `ordinal`. In 22 system libraries, 15 157 exports, 1 846 without a name, as `objdump -p` has them. In a 32-bit image, an export that is one jump through a pointer is recognised as a stub: the pointer was read eight bytes wide, 46 -> 68 stubs in the 11 of those that are 32-bit.

**What a callee reads through is a pointer in its caller too, where it is passed on the stack.** The types of a callee's parameters were read off a form in which an argument past the registers has no name, so a function that hands its own parameter on as a fifth argument of a Win64 call showed it as `uint64_t`, and beside it `void *` for the one it hands on in a register. 8 of 400 functions of a large MSVC program gain such a type; nothing else in them changes.

**The names in a PE's COFF symbol table are read.** An image MinGW gcc, Rust for `windows-gnu` or `lld-link /debug:symtab` made, and nobody stripped, holds the names of its functions and variables in the table an object file has; `sub_…` was printed for them. `function discover`, `decomp`, `why`, `xref`, `contradictions` and `sig gen` have the names now, and every function there is a start, so functions nothing calls directly are listed: 60 -> 82 on one i386 program. Where the names are C++, a call has the arguments the called function's name states, and a constructor returns nothing. A name is printed as the file stores it: on i386 C's `main` is `_main`. An exported name stays the name of its address, an import and its stub keep the import's, and of several names of one function the first is an external one, then the shortest. Against `objdump -t`, `nm`, the debug information and `.pdata`, on 27 images of six programs: 67 612 names, each at its address, none missing, none invented, and every start a function. Still not read: how long a function is, which the table does not state; a symbol in code that has no type, a label or a function of an assembly source (1 to 180 in an image, most of them import stubs, which have the import's name); and the class information of a MinGW C++ program. A table that does not lie whole in the file is not read in part.

**A function template with two arguments of one class is not taken for a constructor.** `Map::put<std::tuple<A>, std::tuple<> >` was one by its last `::`, so its result was not returned in the text (`return;`), and a call of it had no result.

**A floating number in memory is read and written as one.** `addsd xmm0,[rdi]` printed `__addsd(xmm0, *(uint64_t*)rdi)`, and `comisd` the comparison `xmm0 > *(uint64_t*)rdi`. To C that is an integer, which it converts: 1.0 there is 4607182418800017408.0 in the sum. The access says `*(double*)rdi`, `*(float*)&rdi->field_0x8` now, where a floating operation, a comparison or a conversion reads it, where it is returned by a function whose line says `double` or passed to a parameter that is one, and where such a number is what is stored. A variable of the frame that holds one is declared as it, `double local_8;`. Eight bytes that are only copied stay `uint64_t`: the same `movsd` moves two `float`s of a structure. A `float` parameter that a function only stores was `double xmm0` in its line, and is `float xmm0`. With the printed bodies run beside their source and each access read for what it says, 101 of 182 bodies on values that come by two ways were wrong and 7 are, 28 of 80 on parts of vector registers and none, 461 of 2096 drawn at random and 80; those 87 were wrong by the old reader too. By the debug information of six open-source libraries, 2976 accesses to a floating field that said an integer say its type, 543 still say an integer, and two call a field declared an integer a number, where the code compares it as one. Our own measurement did not see it, for the reader that compiles the printed text took such an access for the number's bits. It takes the text at its word now. Still not said: two `float`s passed or returned in one register are `double` in the function's line.

**The sign of a floating number is taken off and turned as C writes it.** `fabs(x) < y` printed `y > (x & *(__m128*)(0x2000))`, a mask at an address, which to C is a comparison with an integer; `-x` was a mask too. They are `fabs(x)`, `fabsf(x)` and `-x` now. Where the bits of a number are in a general register, or are put together there, and a floating number is compared with them, the text says that they are its bits, `xmm0 > __double_bits(rdi)`: C would convert the integer they spell. So does a result put together from two (`copysign`), and what a variable is given that is a floating number: clang chooses one of two by a mask, `xmm0 = __float_bits(((xmm1.1 & xmm3.2) | (~xmm1.1 & xmm0.1)))`. A variable that holds an integer on one way and the bits of a floating number on another is an integer, and what reads the number of it says so: `return __double_bits(v1);`. Still not said: a floating number whose bits are added to or shifted as an integer's, `xmm0.3 + -0x1`. Of a set of functions written for this that take a sign off or turn it: 22 -> 51 of 51.

**A result that one way back extends by its sign and another by zeros is the whole register.** `return c ? a : *p;` of an `unsigned` and an `int`, as `long`, comes back by `mov eax,esi` on one way and `movsxd rax,[rdx]` on the other. It was said to be `uint32_t`, which loses the sign on the second. It is `uint64_t` now.

**A number that a loop makes of the one given is not said to be nothing.** `while (n--) x += x; return x;` leaves the number as it came where the loop is not entered. The function was `void`, and `float x` a `double`; the result is `/*unknown*/` now where something else reads the number as well, and the parameter a `float`.

**`lea r11d,[rdi]` is a copy.** It printed `&rdi`, where the parameter is kept, and not what it is.

**What a decompile costs.** The decompiler works out more about each function, and looks each thing up instead of going through all of the code for it. Counted in instructions of the processor, beside 0.3.10: 400 functions of a Rust program for Windows, one after another in one `serve`, take 1.13 times as many, and one function of 469 000 bytes 1.07 times. On shared libraries it is from as many down to a quarter: 100 functions each of a cryptographic library 1.0, of a C++ runtime 0.84, of a Qt library 0.65, of an interpreter 0.28. In seconds, on a small laptop with Windows, the two versions in turn, the middle one of five runs: the 400 functions 20.6 -> 23.0, one function in a new project 0.58 -> 0.68, the same one asked again 0.16 -> 0.19; the long function, of three runs, 43.6 -> 47.2.

**A single command that asks the reference index of a large program costs up to half less.** The index (`.n0x/xref-index/`: which instructions name an address; `xref to` asks it, and a decompile that needs to know where a jump table ends) was JSON, and each command put it together anew from 63 MB of text. It is a binary file of 53 MB now, taken as it lies. With the index built, one `decomp pseudo` or `xref to` in a program of 86 MB takes 6.6 -> 3.4 thousand million instructions, and 355 -> 233 MB of memory at most; `xref to` in one of 245 MB 9.7 -> 7.3 thousand million. The answers are the same byte for byte. The file is written whole or not at all, and one that is cut short or damaged is built anew, never read in part. An index an earlier version left is removed when the new one is built, which happens once for each program, as after every update.

## [0.3.10] — 2026-12-28

**Read this first: what is better, what to check again, and what is still known to be false.** This release is about the
decompiler's text saying what the program does, and saying so where it does not know.

**How it was measured.** Each printed function is compiled as it stands and run beside the original machine code. On
seven open-source C programs at `-O0`, `-O2` and `-O3`, 1 758 of 1 781 behave like the original (1 680 when the README's
numbers were last taken). On two more builds of the same programs, whose output nobody has read, only counted, 1 159 of 1 190.

| Instructions in the function | `-O0 -O2 -O3` | `-O1 -Os`, only counted |
|---|---|---|
| up to 20 | 1 333 of 1 335 (99.9 %) | 992 of 999 (99.3 %) |
| 21 to 40 | 256 of 259 (98.8 %) | 105 of 113 (92.9 %) |
| 41 to 80 | 97 of 104 (93.3 %) | 42 of 45 (93.3 %) |
| over 80 | 72 of 83 (86.7 %) | 20 of 33 (60.6 %) |

Of the 23 that differ in the first set, the text marks a gap in 16; 7 are silent (33 before). **What these numbers do not
show:** the programs are small and in C, three functions in four have at most 20 instructions, and all are Linux builds.
On whole programs in C, C++ and Rust written for this measurement, 329 of 410 outputs behave the same and 42 behave
differently; the rest could not be compared (22 did not compile, 9 are exception landing pads, 8 have nothing to compare).

**Check again what you concluded from an earlier release on:**
- the arguments of a call, above all floating-point ones, those on the stack, and those of a call through a pointer;
- a function that catches what it throws, and code after a call that throws;
- a `switch` of a program built by MSVC, whose tables were not read at all;
- a value used after a store or a call that may have changed it;
- a condition over two comparisons, a floating-point comparison taken the other way round, a loop counted down to zero;
- a name you saved for a stack slot: slots are numbered anew, and a name is now shown only on the slot it was given to;
- a zero from `xref to`, `xref string` or `rtti scan`.

**Still false in this release.** Without a mark in the text:
- Part of a value on the stack read or written by itself (one byte of a number, an element of an array that is also read
  whole) prints as a variable of its own: what one of the two is given, the other does not have. The comments beside the
  two declarations give their places, and those overlap; nothing else says so.
- A function that takes a block of its own stack of a size known only while it runs (`alloca`, a variable-length array)
  prints the block's address as arithmetic on the address of a local, and compiled as C that lies over other variables.
  4 of the 7 silent mistakes above are of this kind. A Windows function GCC built with a frame over a page prints so too:
  its frame has no size, and what it was given in registers can be lost (`/*call-clobbered*/`). MSVC's have theirs.
- An array or a structure whose address goes to another function is often declared shorter than it is, down to one byte
  (`uint8_t local_50;    // only its address is used`): compiled as C, what the other function writes there goes over the
  variables beside it. In 1 202 functions of a large Windows program, 456 of 844 such variables are shorter than the
  compiler made them.
- A function that returns a structure in two registers (Linux) prints only the first half.
- A pointer you gave a type steps by bytes in the text and by elements in C: `items + 0x10` for one item of 16 bytes.
- `profile` counts no export that has a number and no name; `function eh` finds no handler in a 64-bit PE; `bindings list`
  misses a table held in data; `lua table` gives no text for the strings of a stock LuaJIT 2.1 unless it is told
  `--gcstr-len-off 0x14`.
- On AArch64 `svc` is printed as `int / abort`, as if the function ended there; the code after it follows under the note
  that no branch comes to it.

And with a mark, so you see that something is missing:
- The caller of such a two-register function shows `/*call-clobbered*/` where it reads the second half.
- The same stands where GCC kept a value in a register across a call to a function of the same file that calls others.
- A function with a C++ or Rust name prints the parameters the name states, without the registers they are in, and `this`
  is not among them; the body goes on using the registers (`rdi`, `xmm0`).

Each is an entry marked `false` in `docs/verification/ledger.toml`.

**Found after this release was built** (written here since; its files are as they were, and 0.3.9 does the same). Without a
mark in the text:
- **A condition on memory that is written between the compare and the branch reads the new value.** `cmp dword [rdi], 5;
  mov dword [rdi], 7; je` prints the store and then `if (*(uint32_t*)rdi == 0x5)`, which is never true.
- **A choice between two parameters made by a branch loses its condition.** `return c ? x : y;` compiled to a branch and a
  move prints as `return y;`. Where the compiler uses a conditional move, as it mostly does, the text is right.
- **A function that returns a `float` or a `double` and has several `ret`s can give an integer on one of them**,
  `return rax.1;` where the number stands in `xmm0`: where the number is also stored, converted or handed back as it came.
- **A floating number read from memory prints as an integer of its width**, `return *(uint64_t*)rdi;` in a function that
  returns a `double`. The place and the width are right, the type is not: compiled as C it converts.
- "`function eh` finds no handler in a 64-bit PE", above, says too much: it is so for programs GCC built and for the
  compressed tables newer MSVC writes (`__CxxFrameHandler4`). Others are found.

And with a mark: in a program without names, the rare branches GCC places apart from their function (`.text.unlikely`) are
missing from its text.

**Slower than 0.3.9.** What a call passes and what it leaves is now read off the called function's own body, and that is
more work. Counted in instructions of the processor, 400 functions decompiled one after another in one `serve` take 1.1
times as many on a Linux program of 245 MB (132 to 151 billion), 1.7 times on a Windows one of 86 MB (76 to 126) and 2.5
times on a Rust one of 38 MB (24 to 60); `function summary` and `function typeflow` over every function of a program of
20 MB 1.9 times (179 to 335). And a very long function, which 0.3.9 cut at 8 192 instructions, is read to its end: one of
469 000 bytes takes about a minute, where 0.3.9 gave its first part in 2 seconds. The two whole-program commands stop at
200 and 400 functions unless told `--limit 0`.

**`n0xis-mcp` is deprecated and leaves in 0.4.0.**

**A call prints what its callee takes, and the callee's own line says the same.** What a function takes was worked out in several places, by the registers and by its name, so its line, the calls to it and its body could name three different lists: floating arguments were left out of calls or listed on every one, arguments on the stack printed as writes to a local, and a register an earlier call had changed was passed on. There is now one interface a function: which integer and floating registers its body reads before it writes them, which words of the caller's stack, what its name or a library's prototype declares beside that, and how wide each is. The line and every call are printed from it. An argument past the registers is `arg6`, a `double` is a `double` on both sides, a variadic function says `...`, and a C++ name's parameter the body does not read is still passed. Where the body and the name disagree the body is right, for a link-time optimizer drops what nothing reads. Held to the source on 64 bodies compiled as C and run against the original: in the harness as it was, 10 -> 18 do the same; in one that calls a body through the prototype it prints and gives a name to what only a comment holds, which the first cannot, 14 -> 58, and the other six do not compile, four of them for a result in two registers. [ledger: decomp.call-interface]

**A call whose callee nothing describes says which arguments are certain.** Through a pointer, or to an import with no prototype, every register that held something printed as an argument. What was set for this call and is read by nothing else is now an argument, and what only may be one stands in a comment: `(*rdi)(0x1904 /* maybe also: rdx */)`, `(*rdi)(/* maybe: rdi, rsi */)`. The object a method is found through, its table read from its first word, is passed for certain, and so is what stands before it, `(*rax.1->field_0x8)(rdi, rsi)`; a pointer to a function kept in the object leaves it possible. An address set for the call stays its argument where a read or a store beside the call goes through it as well. A register that only computes the address being called is no argument. A place the callee does not read prints `0 /*not read*/`, never an empty one.

**What a call gave is what its callee leaves.** A `float` or a `double` a call returns was read from a register nothing assigns; it is now the call's value, with its width, through a pointer too where the code after it reads one. A constructor or a destructor of a System V program returns nothing, a function that only leaves something in `rax` says `/*unknown*/`, and a value kept in a register over a call to a function that does not touch it stays that value.

**Imported C functions have their prototypes.** 1 637 of a Linux system's C library, from musl's headers and, for what only glibc has, the text of the Linux Standard Base, and 20 147 of the Windows ones, from Microsoft's own metadata: the kinds of the parameters and the result, nothing else. `scripts/library_prototypes.py` writes them from pinned sources and `--check` holds them to the headers of glibc, mingw-w64 and GCC through a second compiler; a name the two declare differently is in no table, nor is one neither source has. `__isoc23_strtol`, `__isoc99_sscanf` and their like, which glibc's headers write for the plain name, take the plain name's prototype. They say how a call to an import is printed. A program's own function called `send` or `index` is read by its body. Notices: `signatures/NOTICE`.

**A name saved for a stack argument is on the parameter.** Such an argument was a slot, `local_8`, and is a parameter now, `arg6`; a name or a type saved for the slot by an earlier version follows it.

**The first command on a large program with many `switch` tables does up to four times less work.** It reads all the code once, for its functions and its references, and a function with many `switch` tables was decoded from its start for each of them, twice over, and once more for each table to see where instructions start: what such a function cost grew with the square of its length. A function is now decoded once, as far as its last jump through a table, however long it is, and the search for functions no longer makes the text of instructions nobody asked for. On a 230 MB Windows program with one function of 1.2 MB the command runs 158 billion instructions where it ran 699. On an ARM64 program, whose tables are not read, it takes as long as before. The references, the jumps and the functions listed are the same on the eleven programs compared.

**The graph of a function with many tables after its code is built at once.** MSVC writes a function's `switch` tables in one row behind it, inside the extent the image states, and each reading of the function took one of them out of its code and began again: for a function of 1.2 MB with 314 tables the graph took five minutes. The whole row is now taken out in one reading, and that graph takes 20 seconds, opening the 230 MB program included. The answer is byte-identical, and so are the graphs and the bodies of 364 functions with tables compared on six programs.

**The body of a function of a megabyte is printed.** The body of that same function had not come in nine minutes. What each `switch` is printed over was looked for among everything the function assigns, gathered anew for each of its 314 tables and in each round of laying the text out, and at the end the whole text was gone through once for each of 140 000 variables. All of it is now gathered once, and the 299 069 lines of the first megabyte, past which a body is cut and says so, come in a minute and a half, opening the program included. The bodies of 190 functions with tables on four programs are the same byte for byte.

**A local is declared where its whole name is printed.** `local_8` was declared at the head of a body that names only `local_80`.

**`sbb r,r` reads the carry and not the register.** It spreads the carry over a register, how a compiler writes `x ? -1 : 0` with no branch, and it was read as `r - r - carry`: the scratch register it is written to was a parameter of a function that never looks at it. A function of one parameter in a Windows program was printed with four.

**A frame of a page or more is measured from entry.** Programs MSVC built take such a frame by a size in a register (`mov eax,0x17f8; call probe; sub rsp,rax`), and the number in the register was not added up with the stack pointer: from there on slots were counted from a pointer of no known depth, or printed as `rsp.3 + 0x48`, and a slot reached both from it and from a frame pointer taken before the probe had two names. A store through one did not give its value to a read through the other. A move of the stack pointer that leaves it at a known depth is no longer a statement of the text, whatever register it goes through: MSVC's `rsp = r11 + 0x8` at the end of a function, the `r11 = &local_60` before it, and the size a probe is handed are gone.

**A condition two paths set is read.** Where flags of two compares meet (`cmp; jne out; cmp; out: jne x`, how `a && b` and an inlined `strcmp` end), the branch, `setcc`, `cmovcc` or `sbb` after them printed `/*cond(jne)*/` for its condition. It is now worked out after each compare and merged like any other value: `v1 = (a != 1); if (a == 1) v1 = (b != 2); if (v1) …`. Where one of the ways leaves flags nothing reads, after a call, it stays unknown and says so.

**A loop that begins at a function's first instruction moves on.** Such a function (7 of 2 453 in one build of a database library, an inlined string comparison among them) has no block above its loop, and the value the caller gave was taken for the value at every turn: the text read `*rdi` for ever and its `rdi = rdi + 1` was nowhere. The function's entry is now one more way into the loop.

**A loop counted down by `sub` is a `do … while`.** `sub rsi,1; jne top`, as gcc writes every such loop, was tested by what the count had been, `rsi.1 != 1`, so the count needed a copy of itself and the loop a `continue` and a `break`. It is tested by what the count is: `while (rsi != 0)`.

**A function that catches what it throws returns.** `throw` inside a `try` of the same function ends in a call that does not come back, and the way out through its own handler was not followed: the function was said never to return, and what comes after a call to it was cut off the caller's body as unreachable.

**A landing pad reads what the registers held at the call that threw.** No branch leads to the landing pad of an exception, and its body was read as what follows the end of the block that calls, where the function has given its registers back. The cleanup of a C++ or Rust function printed `operator delete()` with nothing in it, read registers nobody had set (`*(uint64_t*)r15.0`), and passed on as the exception what the call returns when it does not throw; a value only the pad reads was dropped where it was made. Now the way into a pad leaves from each call the exception table covers, the pad merges what each left, and what the unwinder sets prints as its own where it is read: `rax.4 = __exception_object();`, `rdx.4 = __exception_selector();`. Where arguments were pushed for the call, which the unwinder takes off, the stack pointer prints as a value and names no slot. A pad could also print several times over, or with no word that it is one; each is now printed and marked once. A result that only a pad seemed to read is no longer given a name. A function whose table covers code with no call in it (`-fnon-call-exceptions`) has no way in from its calls: its pads print as code no branch the engine read comes to. On Windows nothing changes: the handler of a `__try` is still read as what follows any block of the guarded range, so a value printed there may be one set after the instruction that faulted, and the `catch` of a C++ function there is a function of its own, which the body does not show. Checked by running the page: seven C++ functions by gcc and clang at `-O0` and `-O2`, each of their calls told to throw, printed, compiled, and compared with the originals under the real unwinder: 0 -> 28 of 28 bodies give their cleanups and handlers the same values. [ledger: decomp.landing-pad-values]

**An atomic exchange, a compare-and-exchange and the older spelling of every vector instruction are read.** `lock xadd`, `xchg` with memory and `lock cmpxchg` stayed as `// asm:` lines, and what they left in a register was unknown from there on. Each now prints as one read and one write, the write under its own name: `old = *p; *p = __atomic_xadd(old, x);`, `__atomic_xchg(old, x)`, `__atomic_cmpxchg(old, expected, x)`. The loop around a compare-and-exchange tests `old` against what it expected. Fifty-one vector instructions were known in one spelling only, most of them in the one a compiler writes when told of AVX: both are now lifted from one table, and a test fails for a row with half a pair. Two had lost an operand: `shufps` its selector, `blendvps` its mask. The multiply-add of four operands (`vfmaddsd xmm0, xmm1, xmm2, xmm3`) had one too many: it only writes `xmm0`, and was printed as reading it. Checked by the processor running the same bytes. [ledger: decomp.exchanges] [ledger: decomp.vector-forms]

**A write to one lane of a vector register keeps the others.** `cvtsi2sd xmm0,esi; movups [rdi],xmm0` printed `__cvtsi2sd(rsi)` as all sixteen bytes stored, and a `movsd` between two registers printed as a copy, so the upper eight were wrong and nothing said so. The same held for the conversions between `float` and `double`, `sqrtss`, `roundsd` and `movq`. The text now says what is kept, `__movsd(v1, __cvtsi2sd(rsi))`, where something reads it, and stays the plain number where nothing is found to. [ledger: decomp.lane-writes]

**`disasm` prints a jump table in the code as a table.** MSVC writes a `switch`'s table after its function, in the code, and the listing read its words as instructions, a branch into the middle of a case among them, and then the head of the next function in the wrong step. Each entry is now a row of its own, `dd 0x018303a5` with `target`, the jump that reads it and the value of the index that picks it; the small indexes of a sparse `switch` are `db` rows. Such a row has `kind: "data"`, `count` is of instructions alone, and `--count` holds the rows. A table the engine refused keeps its bytes as they were, with a `note` where it begins that says why. The image's `xref` index says where the tables are where it is built already; `disasm` does not build it, and without it reads the function at the address and says from where on it did not look. (`disasm.table-bytes`)

**A conversion is printed once.** An operand cut to its width and then to the width of the operation printed both: `(uint32_t)(uint32_t)v1`, `(uint8_t)(uint32_t)(x + 1)`. The inner cast is left out where the outer one gives the same value without it: the two are the same, or the inner one keeps at least as many bits of an integer expression. A cast of a bare variable to another width stays, since the variable may hold a floating value.

**A place is read again after a store or a call that may have changed it.** Two pointers a function is given were taken not to be equal, and so was a pointer read from memory or returned by a call: `*a = 1; *b = 2; return *a;` printed `return 0x1`, where the compiler reads `*a` again because `b` may be `a`. The same held for a store of another width, a store on one way only, and a list's `p->next`; and past a call, where only an argument too many hid it. Now a value stored through an address is printed in place of a later read only where nothing between them can reach it: the address is a slot of the function's own frame, a fresh allocation nobody else was given, or the store between is beside it off the same pointer. A read printed now is one the program makes. [ledger: decomp.stored-value-read-again]

**A call stands where the program makes it.** A call whose result is used once is put into the expression that uses it, and it was put there beside whatever else the expression read: `f(&v[0], &v[i]); return v[1] * 100 + x;`, with `x` the call's result, printed `v[1] * 100 + f(…)`. C gives the two operands no order, so the text did not say that `v[1]` is read after the call has changed it. In an arm of a choice, `c ? f() : z`, the call was made on one way only. Such a call keeps a line of its own; one whose result everything beside it is computed from (`*(f() + 8)`, `g(f())`) is still folded. [ledger: decomp.stored-value-read-again]

**A jump that ends a function is a call where it goes to a function, and is said to be unread where it goes to a label.** `return table[i](x);`, `return (a ? f : g)(x);` and a computed `goto` compile to the same `jmp`, with the stack given back. The first two printed `// indirect jump (unrecovered)`, as every jump through a table or to one of two addresses did. Now each address the jump can take is followed, through a choice, a join and a table the image or the stack holds: where every one is a function's, the body prints `return (*...)(args);`. Where the function names a place of its own, by its address or in data it points to, the jump stays unread, and that now covers `goto *state->resume`, which printed as a call of a method. A tail call after a call that may throw is seen as well; the edge to the landing pad had hidden it. On the 57 functions with an indirect jump in 48 builds of a public decompiler test set (gcc and clang, `-O0`, `-O2`, `-O3`): 20 -> 6 unread, the six all computed `goto`s. The bodies of a source of such calls, built by gcc and clang, were compiled and return what the originals return. [ledger: decomp.tail-call-through-pointer]

**A jump table's bytes are no code even where the table is refused, and a `switch` in a case of another is read.** The bytes of a refused table were swept as instructions, and what they seemed to name was taken for the start of another table, inside one that was then refused as well. And MSVC writes a `switch` in a case of another over the same value with no guard of its own: the first one's holds there. On a PE with 29 MB of code that an MSVC build made, against the tables' words read by a separate script: 942 -> 1 047 of 1 111 such jumps read, 0 wrong. [ledger: decomp.image-relative-table]

**A case that leaves the loop around its `switch` leaves the loop.** It printed `break;`, which in C leaves only the `switch`, so the text went on with the loop's next turn where the program had left it: an interpreter that refuses an opcode by leaving its loop was printed as one that goes on to the next. It is now `goto` to where the program goes. A `break` of a loop with no `switch` between is as before.

**A printed `switch` selects on its index.** gcc at `-O0` works out the offset into the table before it reads it, and the body printed `switch (v1)` with `v1` the address the jump goes to, over the cases of the index: no case could match, and nothing said so. A table read through a table of bytes could print `v2 = table[v2]; switch (v2)`, where one name held both. Now the value printed is the one the table is read by, a name is kept apart while a `switch` still reads it, and where neither can be shown the text says at the place what the register holds. The address the jump went to is no longer printed above the `switch` that stands for it (`v1 = *(v2 * 4 + 0x3008) + 0x3008;`, a value no line read), unless a case reads it. A guard written as a subtraction (`sub rax, 9; ja`, clang at `-O0`), or of an index kept in the frame, is read as a guard, so its `switch` no longer carries the note that none was. Checked by running the page: the printed bodies of three such functions by gcc and clang, and of seven in the MSVC form, are compiled and return what the originals return for 48 values each. [ledger: decomp.switch-selects-its-index]

**A library call shows every argument the function takes.** The built-in prototypes of `fwrite` and `fread` had three parameters, so the stream was missing from each such call with nothing to say so; `ReadFile` and `WriteFile` had four of five and `CreateFileW` and `CreateFileA` four of seven, those Win64 passes in registers. The rows are now held to the C library's and the Windows headers, compared by the compiler itself, and an argument past the registers prints as `/*stack argument 4*/` where its value is not read.

**A stack slot has one address, and an object handed to a call is reachable whole.** A slot was known by the register its address was formed from, so `[rsp+0x50]` and `[rbp+0x10]` of one frame were two places: a store through one did not replace what the other had stored, and an object whose address a call was given kept only the field at that exact address. The default style left out stores the callee reads and returned values the callee had already changed. Every slot is now placed from the stack pointer at entry, whichever register reaches it, and once an address of the frame leaves the function any slot but a register save may be read or written through it. On 17 small functions the processor answers 35 calls; the optimized form had 24 of them wrong and now has none. In 92 functions of a large MSVC program, 70 stores in 18 functions were missing from the output; the 11 still left out are register saves. Slot names have one origin a function: any two are as far apart as the two addresses, where `lea rdx,[rsp+4]; mov rcx,rsp` printed `&local_4` and `&local_neg_8`; every slot the text names is declared. The stack pointer handed over prints as its slot's address (`f(&local_0)`, not an `f(rsp.3)` nothing assigns). Where its depth is not known, as in the loop that probes a variable-length array page by page, it prints as a variable the text assigns, and what is written beside it is no longer called a slot. What else changes: the prologue's register saves no longer print; a block no branch the engine read leads to keeps its slots' names only where every call and unread jump has the stack pointer at one place, and prints `rsp.26 + 0x10` elsewhere; **slots are renumbered**: of 1 549 slot names in 272 functions 287 are gone and 55 now belong to another slot of the function; what becomes of a rename or a type saved under one is the next entry. A new function takes 1 to 6% more instructions to decompile (the longest of a 245 MB ELF 7%). [ledger: decomp.stack-slots]

**A name or a type saved for a stack slot is never shown on another.** Slots are renumbered (the entry above), and saved names are kept by the slot's name: a `late` saved by 0.3.9 on `local_8` printed as `late = 0x7;`, on the slot where an argument is pushed, with nothing said. A record now says which numbering its keys are in (`"var_key_version": 3`), and a slot's key from an earlier one is kept apart. It is applied only in a function all of whose slots are shown to have kept their names: everything the function forms from `rsp` or `rbp` is formed at one place. One `push` is enough for it not to be, so in most functions such a name waits. Those that wait are listed, with why and how to set them again, in `data.waiting_vars` and the note of `decomp pseudo`, `annotate show` and every variable write; setting the name on its slot ends the wait. Names of registers and values stay as they are, nothing on disk is lost, and an older build refuses the new file rather than read its keys as its own. Checked by saving a name on every slot of 817 functions of six programs and libraries, by the old numbering: 100 functions keep theirs, 484 names, none on another slot; in the other 717 none is shown. Read as before, 854 of the lines that name a slot in one of those libraries had one on another. [ledger: annotate.slot-names]

**The jump tables MSVC writes for x86-64 are read.** Such a program's `switch` reads offsets from the image's base (`lea rB,[base]; mov eE,[rB+rI*4+table]; add rE,rB; jmp rE`), a sparse one through a table of bytes first. None of these was read, or the image's header was taken for the table; the table's own bytes, which lie in the code, were decoded as instructions, and a table after its function was listed as the next function. Now the graph, `decomp pseudo` in every style and `xref` read them by one rule, with every value of a table of bytes sent to its case. A base taken once at the top of a function is followed on every way to the jump and used only where all of them have it; a table with no guard of its index, or with an entry that is no instruction of the function, is refused, and `ir build` now says why. On a 170 MB PE an MSVC build made, with the target of every entry checked against the table's words by a separate script: 23 -> 2 600 of 2 661 such jumps in its graphs, 0 wrong; on a 4.7 MB library not used while writing it, 0 -> 87 of 98. 118 places inside tables are no longer listed as functions there, and 45 functions after tables now are. The first command that needs the image's reference index takes about a third more processor time (11 to 14 s on that image, once per image); a new function takes no longer than before within the spread of the runs. [ledger: decomp.image-relative-table]

**A printed literal reads back as its bytes, in any script.** C takes every hexadecimal digit after `\x`, so in `"\xef\xbc\x9afunc_no_args()"` the `f` was read into the byte before it. A character past ASCII now prints as itself, as `strings` prints it, and a byte that is no character, or a character nothing would be seen of, as three octal digits, which end where they end. A literal with characters past ASCII was read only as a `printf` format and printed as its address anywhere else; it is text now, by the rule `strings` uses. Checked by gcc: every pair of bytes, alone and between two characters, printed, compiled and compared, 130 050 literals under two standards, all the same bytes. Of the addresses compilers formed in 166 system static libraries whose bytes read as such text of four bytes and more, all 270 were in a section for strings. In 48 builds of a public set of C programs, literals gcc reads as other bytes 42 -> 0, and strings printed as an address 162 -> 0. [ledger: decomp.literal-spelling]

**A field of `this` is named only through `this`.** The fields of a method's object were given to its register, so whatever the register held later had them too: `v11->vftable = (uint8_t)rax` for a byte stored in another object. They now belong to the values that hold the object, the one the method was called with and its copies, and the vtable pointer is named only where a whole pointer is read or written. In 1 704 functions of a 245 MB clang-built ELF and a system GUI library, `->vftable` 269 -> 158 places: 26 of the 111 gone were accesses narrower than a pointer; 83 were pointer reads through another value, 77 of them called through, so another object's vtable pointer that the old text named by luck and that now prints as a plain read. [ledger: decomp.fields-of-this]

**A floating constant prints as its value.** `v3 > *(uint64_t*)(0x1021768)` left the reader to open the address; it now prints `v3 > 255.0`, with `f` on a 32-bit one. A constant prints so where an operation in the body reads it as a number of that width (`mulsd`, `ucomiss`, a copy that leads to one) and its bytes can never change: in memory nothing writes, with no relocation over them. The digits are the shortest that read back to the same bits; an infinity or a NaN shows its bits. A number built in a general register and moved over prints the same way. What is only copied, passed to a call or returned keeps its address, since the same `movsd` moves two `float`s. Checked against the file's bytes read by Python and the instruction objdump shows at each address: 4 608 constants in 2 995 functions of four images, all with the right bits, all read by a floating instruction, none in memory the program writes. [ledger: decomp.floating-constants]

**Text in a body is text, not whatever lies at a number.** An image that loads anywhere is based at 0, so each field offset and size is also the address of something in it: `*(rax + 0xbe8)` printed as `rax + "..."`, a piece of a note. In such an image a constant is now an address only where the code forms one (a `lea`, or the whole address of a read). Two more things that read as text are none: a word the loader fills with a pointer (a table of pointer and length pairs printed as `">x9C"`), and the end of a literal, where a Rust program's next literal begins; that prints as text only where the body also holds that literal's length. And a literal of two or three characters (`"id"`, `"%s"`) prints where its address is taken in memory nothing writes: of 2 124 such addresses in 17 system static libraries, 34 were not in a section for strings. On a 245 MB clang-built ELF, 150 random functions: 54 pieces of a note printed as literals -> 0, 7 short literals gained, none lost. On a rustc-built Windows program both reported literals are gone; on three rustc-built Linux programs the 1 747 literals of 2 100 random functions stay as they were. [ledger: decomp.literals-are-text]

**A negated floating condition prints as a negation.** A branch taken where `a > b` does not hold printed `if (~a > b)`: `~` turns over the bits of `a`, and the text states another condition. It now prints `!(a > b)`, or the opposite relation where one says the same for a NaN too, and never `a <= b`, which a NaN does not satisfy. Read together, `jne` and `jp` after one comparison are `a != b`, and a `jne` alone, which a NaN does not take, no longer prints as `!=`. Between two general registers, where `rdi > rsi` would order the bits as integers, the relation keeps its name, `__fcmp_ogt_sd(rdi, rsi)`. Checked by the processor: 36 branches after `ucomiss` and `ucomisd` (every condition, both layouts), each printed body compiled and run beside the original over NaN, both zeros, infinities and ordinary values, 2 304 cases, all the same. On a 245 MB clang-built ELF, lines with such a `~` in 150 random functions 29 -> 0; on a system GUI library, in 1 200 random functions 81 -> 0. [ledger: decomp.negated-conditions]

**A function's signature takes what the function reads.** On a Windows program rustc built, with its PDB, a name with a `(` among its generics (15 511 of 70 804) printed no parameters at all; a flag set in one byte of a register (`setae r8b`) made a parameter of the rest; `pcmpeqd xmm1,xmm1`, which only writes ones, made a `double` that hid the pointer really passed; and a function named after its module had the module for a class. Each is now read as the processor does it, and a byte written for a call is asked of the callee. Against register liveness computed from objdump alone: 268 -> 285 of 300 signatures right there, 931 -> 987 of 1 000 on a Linux Rust program, none found to have become wrong. Names from a PDB print with `::` throughout. [ledger: decomp.signature-reads]

**A target killed during a watch is reported gone on a busy machine too.** `debug watch` reads back that its debug register is out of the target before it answers. A killed process stays readable for a moment before it is a zombie, and in that moment every way of reading it is refused; the answer was then an error saying that a thread might still hold the register. A thread that was killed or is exiting now counts as ended, by what the kernel says of it. Under a processor load of 35, 13 of 140 runs gave that error. A living target whose registers cannot be read is still an error.

**A new function of a large program rustc built decompiles in under a second again.** Printing a literal by its stated length (the entry below on rustc literals, unreleased) read all the image's code in every process, and any constant in an address asked for it, a field's offset included. The lengths are now asked for only where the bytes could start a literal, and kept in the project between commands. The reference index, built by the first command on an image, no longer makes the text of instructions it does not show. On a 60 MB program a new function takes 0.6 s where it took 8.2 s, and the first command 3.7 s where it took 18.5 s; on a 245 MB ELF the first command takes 7.9 s of processor time where it took 14.2 s. The first function that prints a literal still takes about 9 s, once per image. Every answer is byte-identical to before.

**A function whose end the image states is decoded only to that end.** Every graph (decompilation, `ir build`, `why`) decoded its whole window, 4 KiB or more, and then kept what starts before the stated end. On a .NET image that was 1 306 instructions decoded per function to keep 33; on an ELF, 1 101 to keep 158. It now decodes what it keeps, and every answer is byte-identical to before. A whole-image `ir manifest` of an ELF runs 11.4 billion instructions where it ran 22.1; 50 decompilations on the .NET image run 4% fewer. Functions with no stated end (stubs without an unwind entry, images without unwind tables) still decode the whole window.

**A literal of a program rustc built prints as its text.** Such a program's literals carry no NUL, so the decompiler printed each as its address. Each now prints as exactly the bytes its length says, taken from the same references `strings` cuts its runs by, so the two agree on where every literal ends. A formatting call's fixed message, which rustc passes with 2n+1 rather than n, is not read as running on: it prints as its text or as its address. An address given two lengths, or none, still prints as the address, and nothing changes on other images. The lengths are read the first time a literal is to be printed, once per image; a decompile answered from the cache and every other command take no longer than before. Against objdump in 100 random functions of each of three rustc-built programs: right 0 -> 62, 0 -> 88 and 0 -> 83, wrong 0. On a 73 MB .NET image and a Windows runtime DLL, 100 functions each print byte for byte as before. [ledger: decomp.literals]

**A table of numbers is no longer read as wide text.** `strings` (and the text search that shares it) took any run of printable characters for UTF-16 text, and two bytes of a table are often one: a newer Python binary gave 847 wide strings, half of them rows like `ÿÿÿÿÿÿÿÿ` and `āāāā`. A run of plain ASCII is read as before; a run with other letters must now read as words: letters living languages use, one script per word, no letter three times in a row, and a word of three letters or a mostly ASCII run. Translated messages in 38 languages, planted: 135 657 of 135 845 whole, 64 cut, 124 lost (signs, single letters, letters outside common use). Wide strings with non-ASCII characters in 500 system images fell from 39 843 to 2 470, where a sample of what was dropped held no text. [ledger: strings.wide-text]

**A literal prints as its text, and only where it ends where the image says.** The decompiler printed a literal only when the bytes at a constant were a NUL-terminated ASCII string, so a NativeAOT string object (whose code names the object, 12 bytes before the text) and a wide literal (`L"..."`) printed as addresses. Both now print as text, an object with its address in a comment. On an image whose strings do not end at a NUL (one built by rustc, whose literals are cut by a length, or one whose runtime keeps string objects), a raw literal is no longer read up to the next NUL: on such a program the old build printed several neighbouring strings joined as one (49 of 82 printed literals in 100 functions were longer than the code reads), and those now print as addresses until the length is taken from the code. Braces inside a printed literal no longer count when `else if` chains are folded. Checked against the bytes: string objects in nine functions of a 73 MB image 0 -> 80 of 84 printed (3 longer than the 199-character bound, 1 in a store the output leaves out); wide literals in 25 functions of a Windows runtime DLL 0 -> 40 of 40. [ledger: decomp.literals]

**Every reference names the function it comes from.** The rows of `xref to`, `xref string` and `xref from` gave the referencing instruction's address but not the function holding it, so finding who calls something took one more question per row. Each row now carries `in_function`: the function's start and name, or `none` with the reason, answered exactly as `why` answers for that address. Checked against the image's own unwind table and an independent list of method names on a 73 MB .NET 10 image: 42 rows of four targets, extent and name 41 right, 1 correctly in no function, 0 wrong; on a gcc build with symbols, 9 590 rows against `nm -S`, 0 wrong. [ledger: xref.in-function]

**The `goto` style says each switch case's value.** Its switch dispatch printed `case -> goto block_5;` once per entry, so which value went where was left to the reader; it now prints `case 0x0 -> goto block_5;` from the same recovered table the default style uses. Checked against the table's bytes on 10 label-relative tables of a 73 MB image: 0 -> 10 right. [ledger: decomp.goto-switch-cases]

**A NativeAOT instance method declares `this` whether or not its body reads it.** A method the metadata declares an instance method printed `(void)` when its body never touched the first argument register (a non-capturing lambda is an instance method of a compiler-made singleton); the prototype is the declaration's, and callers pass `this`. On 30 constructors and such a lambda, `this` 12 -> 31 of 31; 30 static constructors still take none.

**A `xref string` hit's preview stops at the end of its string.** It showed a fixed window that ran on into the next bytes (`ReadSettings............ReadSett`); it now ends at the string's terminator. 1 -> 12 of 12 sampled hits within their string.

**Leaving SSA copies nothing out of a register that holds no value.** Where paths merge after a call, the default style printed copies from versions nothing on the page assigns (`rcx.5 = rcx.316;`): the version a call left in a volatile register, or the entry value of an argument register the signature does not take. Recovering label-relative jump tables made far more such merges reachable: 73 copies in one 4.8 KB function, where there had been 2. A copy is now built only from a version that holds a value, and a read of one that holds none says so (`/*call-clobbered*/`, the entry value marked `/*from caller*/`, or `/*no value on any path*/`), in every style; what an argument register came in with keeps its own name where it is no named parameter, as in the body of a variadic function, which stores the registers its dots came in, and never takes that of a variable no line sets; float return registers keep their names, since a callee may have left its result there. On two sets of functions with such tables (31 and 55), copies from a name nothing assigns 91 -> 0 and 368 -> 0, other reads of one 8 -> 0 and 10 -> 0 (one left in each is a prologue `push` printed as a store, a separate known defect); the bodies run against their source did not change. [ledger: decomp.no-phantom-copies]

**A jump table of offsets from a code label is read, and no longer misread.** A JIT writes switches as `lea table; mov e,[table+i*4]; lea base; add; jmp`, where each entry is an offset from a code label rather than from the table. Such a jump was left unresolved, or, where the label could be read as a table, read wrong: the label's code bytes were taken for entries. Now the label is the base, the count is the guard's (`cmp i,N; ja`), and the table is kept only when every target is an instruction start inside the function; otherwise it is refused with the reason. On a 73 MB .NET 10 image unresolved jumps fell from 7 756 to 34, and 80 jumps the old reading resolved to wrong targets now go where the table says. Checked against objdump and the table's bytes by a separate reader: 60 random jumps of the shape, right 0 -> 60 (old: 4 wrong, 56 unresolved); 54 of the 80 misread, wrong 54 -> 0; an assembly fixture of both forms agrees with the processor. [ledger: decomp.label-relative-table]

**A NativeAOT method's prototype prints the types its metadata declares.** A body named from the metadata printed the return type the engine guessed from its registers: `Void` methods a width and `return rax.N`, `Boolean` methods `uint32_t`, no `this`. Now its return type is the metadata's (`void`, `bool`, the fixed-width integers, `float`/`double`, a pointer for a class, string, array or interface; a value type keeps the engine's width with the declared type in a comment), an instance method's first argument is `this`, and a call to such a method takes the declared type, with a small type held whole as the callee extends it. A rename or a PDB still wins, and takes the types with the name. On a 73 MB .NET 10 image, 300 methods with a register jump: right 50 -> 300 against the metadata; that the metadata is read right was checked apart from it (callers of `Void` methods never read the return register, `Boolean` methods return only 0 or 1, parameter types agree with an independent reader in 91 of 100). Name tables kept by an older build are read again. [ledger: aot.declared-prototype]

**`n0xis-mcp` is deprecated and leaves in 0.4.0.** It answered 27 of the 126 commands over MCP; the CLI answers every command with the same `ok/data/meta` JSON, and `n0xis serve` keeps one image loaded for a program that asks many questions. Releases carry it until 0.4.0.

**A block no branch the engine read leads to prints its own arguments.** Where an indirect jump is not resolved, the blocks it reaches were kept unrenamed, and copy propagation, keyed by register name over the whole function, carried one such block's `mov rcx, r15` into every other, so in the default style their calls printed another block's arguments (`AddIfNotPresent(r15, rax, rax)` three times where the bytes pass `0xf7`, `0xf6`, `0xf5`), while `--style goto` was right. Each such block is now renamed from an entry of its own, with its own dominators and phis, and what it leaves flows into the reachable block it jumps to. Checked against objdump: on the oracle's arms (gcc and clang, -O1 and -O2) wrong 20 -> 0; on a 73 MB NativeAOT image, arguments in such blocks of 30 functions wrong 28 -> 0 and of 13 others 65 -> 0. The bodies run against their source did not change (365 of 365 the same outcome). One consequence measured against that image's metadata: return paths through those blocks now count, so 22 more methods declared `Boolean` print the `uint32_t` their `mov eax, 1` writes, as 27 others already did; the metadata's types are not used yet. [ledger: decomp.unreached-block-arguments]

**`xref string` finds a NativeAOT literal through its string object.** Code in a NativeAOT image takes the address of a literal's string object, 12 bytes before its text, so a search that followed references to the text answered `count: 0` over a literal 25 instructions use, and did not say it had not looked. On such an image a UTF-16 occurrence that is a whole string object (a pointer into the image, its length, the text, a NUL unit) is now reached by a reference to the object's start too, marked `lands_on: string_object_header`. A process or a snapshot is not read for its runtime, and its answer now names that form among what it did not look for. Checked against objdump on a 73 MB .NET 10 image: of 30 sampled literals, 0 -> 30 answered with every reference; a PE of another runtime gives the same answers as before. [ledger: xref.string-object]

**A NativeAOT method name names the type that declares it.** Names read from the reflection table took their class from whichever type's method list held the method's record, but the metadata stores identical records once and a record does not name its owner, so identical methods of different types all took one class: on a 73 MB .NET 10 image 42 786 of 116 638 names had another class than the runtime gives, and seven different bodies printed one name. The class is now resolved as the runtime resolves it, from the entry's declaring type through the type map (or that type's generic definition), and kept only when the record is in that type's list; an entry whose type is not established gets no name and is counted in `invoke_refused`. Checked against the image's own vtables: bodies named after a type that does not hold them, 12 035 -> 0 of 14 214. Name tables kept by an older build are read again. [ledger: aot.invoke-owner]

**Multiply and divide are translated in every width.** The one-operand `mul`, `imul`, `div` and `idiv` were translated only at 32 and 64 bits; at 8 and 16 bits the body printed the instruction as a comment (`/*mul bl*/`), so it did not compile. Now each width writes what the processor writes: `ax = al * src` at 8 bits (signed for `imul`), `dx:ax`, `edx:eax` and `rdx:rax` above it, the high half of a 64-bit product through the existing high-product form, and the four divisions their quotient and remainder halves; `cwd` is translated for clang's 16-bit signed division. A division the processor would fault on is stated by the call that performs it. Checked against the processor on 30 forms at boundary and random operands, and on a C oracle (25 functions, gcc and clang at -O1 and -O2: 100 of 100 bodies behave as the source). On a generated set of 600 bodies, those that did not compile fell from 105 to 40; no body that was right became wrong, and bodies that now compile show the stack-array defects that the placeholder had hidden.

**`aot symbols` reads images built by .NET 10.** .NET 10 packs each metadata handle as a 7-bit type and a 25-bit offset; the reader assumed .NET 8's 8 and 24, so on a .NET 10 image every offset landed in unrelated bytes and the command ran out of memory copying "names" hundreds of megabytes long. The packing is now decided by the image's own first stack-trace token, and a token that fits neither packing is refused with the header version. Two bounds keep a misread from growing: a name that is not UTF-8 is refused, and an array of more than 32 dimensions is a misread. On a 73 MB .NET 10 image the full list (169 406 methods) takes 9 s and under 300 MB. The reflection table of such an image also carries a method handle on entries whose flag says it does not; those 116 638 methods were dropped and are now read. Checked on that image: a property's getter and setter, where both are plain field accesses, touch the same field in 21 of 21 sampled pairs (0 of 21 with the getters shuffled), and setters store to the object at the named address in 54 of 150 against 0 of 150 at the next named address.

**A return type is as wide as the function defines in the return register.** The printed return type was `uint64_t` whenever the value came out of a call or nothing narrower was found, so a function that sets one byte promised 64 bits of which 56 were garbage. Now each return path gives the width the function writes: `setcc` or a byte move over a register the function did not set gives 8, `cbtw` or a word move 16, a 32-bit write 32, a full write 64; a byte or word written over a value the function itself put there merges with it (64 when that value was 64); a register zeroed by `xor` says no width; a value carried out of a call takes the callee's own width, or the declared width of a callee in the prototype table, on any path. A callee with no known width gives `/*unknown*/` instead of a guessed `uint64_t`. Measured against the source and the producer's DWARF (private sets, [ledger: decomp.return-width]): on a fresh generated set of 600 bodies, wider-than-source returns 185 -> 136 with no body becoming wrong or unknown; on 34 shared libraries of a Linux distribution, return widths that were wrong 1312 -> 274, at the cost of 181 right widths and 481 right "returns a value" facts that now say not known (a value passed on from an unknown callee).

**`n0xis feedback` writes to the project, and sends only when told.** `n0xis feedback "text" [--attach FILE]...` shows the report as JSON, byte for byte what would be sent, saves it in the project's `.n0x/feedback/` (or the temporary directory), and prints a prefilled issue link and the contact address; `--send` sends it. `--with-error FILE|-` adds an error envelope the user hands over, as its code and its message with every path, address, file name and quoted span replaced; nothing records errors on its own. A report holds the schema, the version, the OS family and architecture, the text (at most 64 KiB) and each attachment's type, size and digest, PNG or JPEG by its bytes and at most 10 MiB, and nothing about what is analysed: a test runs the real binary in a project that has analysed a planted image and searches the report for its path, name, a planted string and an address, and fails when a leak is planted. The receiver's address comes from a new optional `feedback` field of the signed update manifest, never from the binary; a report goes with a proof of work for the receiver's nonce. No MCP tool and no `serve` method sends one. `n0xis-feedback-receiver` is the service: loopback only, every limit, the nonce, the work and each attachment's magic checked before anything is stored, 507 past its quota, IP addresses in memory only, `export` and `delete` by digest for the pull, every number from its configuration. What is sent and kept: [docs/FEEDBACK.md](docs/FEEDBACK.md).

**A switch has one bound, the guard of its index, in every answer.** `ir explain` gave the guard's bound, but the graph that `ir build` and `decomp pseudo` read still took the nearest comparison against any constant: on a loop's dispatch a step limit of 99999, and 31 case edges for a table of 13 (gcc 14). The graph's bound is the guard's now, and `ir explain` says the graph's. Checked against the bytes, not the source: the jump-table tests take each table's guard from `objdump` (the `cmp` a `ja` or `jae` follows before the table load), on gcc 16, gcc 14, clang and mingw builds, and require `ir build`'s bound and as many case edges as it lets through, `ir explain`'s line, and no `case` label past it; gcc 14 guards a table whose default is unreachable, which the source did not say. On the five images 11 bodies change: where a guard is read the new bound is the bytes' (Lua `cmp eax,0xa` 40 to 10 and `cmp al,0x22` 24 to 34, fd PE `cmp rbp,4; jae` 4 to 3 on 12 tables, `and esi,3` 1 to 3). Where none is read, the read stops at the first of: the index's width where it was widened with zeros (a `movzx` of a byte: 256 entries), the end of the function the image states, the next address code takes, and an entry that is not code; the switch says which (`end` in `ir build`), and the body says above it that no guard was read, what held the read and why it stopped, which counts against `quality`. It had read on while the entries were code, cases no index reaches: on fd's ELF 3 entries (the nearest comparison) became 90 and now 4 at the function's end, 2 became 256 and now 4 at the next table; on fd's PE 4 became 9, and 9 stay (entry 9 is not code), 13 became 116 and now 13 at the next table. Of 757 tables on the five images with no guard read, the graph's count changed on 571; of 1307 with one, on 13: masked or guarded to 8 or 16 values whose table the next one starts inside (fd ELF and PE, 8 to 7 and 16 to 13, as `xref from` already read them). The function's end stops only a read no guard holds: on Lua it had cut three guarded tables of 34 to 4, the default being in the `.cold` part gcc split out, which a stripped ELF states as a function of its own, and a case of the function itself was lost with the rest. A graph reads its tables against the image's table bases, the list `xref` reads against: from its function's own code, 15 tables read one or two entries into a table only the next function names (rg's PE 11 for 9, two into the middle of a `ud2`); now all agree with `xref from`. The first graph on an image builds that list with the xref index, kept in the project: on fd's and rg's PE a first `ir build` went from 0.05 s to 0.9 s and 1.3 s, a second function costs 0.05 s more, a repeated one nothing. The guard of the register an index was copied from is the index's (`mov r11d,r9d; cmp r9d,0xc; ja`): fd's ELF bound 15 became 12, and two tables guarded through a call now read a bound of 5. A compiler missing for those tests now fails them.

**A register a local callee does not write keeps its value across the call.** gcc allocates registers across a call to a function in its own unit by what that function clobbers, and keeps a value in `rsi` or `r8` over it; the body printed `rsi.1`, a name nothing defines, where the machine reads what was there before the call, and the signature lost the parameters read that way. The marker the lift puts on each register a call may change now goes where the callee's own instructions show it is not changed: a leaf read to its end, its writes as the decoder lists them, the answer `function summary` gives as `clobbers` with `clobbers_complete` (one rule now, for both). A callee that calls anything, leaves by a jump not read, or was cut keeps every marker; x86-64 only. A marker is asked about only where something after the call reads the register, and a later call's argument list is no such read: the lift hands every call all the convention's argument registers. Counted, they made every call site ask its callee, `decomp pseudo` on fd PE (40 functions, seed 7, warm, least of 5) median 0.028 s to 0.038 s, p90 0.078 s to 0.136 s; now 0.027 s and 0.085 s. And a register a callee leaves holds a value at the next call whether or not it is passed: where that call's count is not known, such a position is no evidence of an argument, as the marker had made it (`luaV_equalobj` was given 5 where it takes 3). On the five images the names read that nothing assigns go 164 to 158 on Lua and 122 to 121 on libFuzzer, Lua's exact parameters 630 to 632, Lua's call arguments 2 605 to 2 611 exact, 418 over before and after, 63 to 57 under, and the behaviour sets 227 to 230 of 242 and 115 to 117 of 123. A callee that is no leaf (gcc keeps `esi` over one that calls a leaf) is not read through.

**A multiply and shift that divides for every operand is a division.** `x / 10` compiles to `(x * 0xcccccccd) >> 35`, and the text said the second. It says `(uint32_t)x / 0xa` now, and `(int32_t)x / 0xa` for gcc's and clang's signed forms (the floor plus or minus the sign), at 32 and 64 bits, where the error bound holds for every value the operand can hold: with `m * d = 2^n + e`, `e * (2^w - 1) < 2^n` unsigned, `0 < e` and `e * 2^(w-1) <= 2^n` signed. The bound is checked against every operand at 12 bits, for each multiplier it accepts for the divisors 2 to 299, and each compiled form is run by the emulator against C's own division on 4 000 operands. A multiplier one off, a logical shift that would put zeros in the low half, and gcc's add-back form for `unsigned / 7` stay the multiply and shift they are. On the five images: fd ELF 3, fd PE 4 and libFuzzer 1 such divisions, by 100, 400, 36 524, 86 400, 146 097 and 10^9; the behaviour sets unchanged (227 of 242, 115 of 123). A signed divide of two constants now folds signed: `-55 / 10` was a large positive number.

**A `continue` is the innermost loop's, and an indexed frame slot has the slot's name.** A jump back to the header of a loop further out printed `continue;`, which C binds to the loop around it: gcc -O2's nested search with a `goto next` out of its inner loop printed `continue;` inside the inner `do { } while`, which runs the inner test where the machine goes back to the outer header. Such a jump is a `goto` to the outer header's label now, and a loop that tests first carries that label before its test, where a `goto` into it lands on the test. On the five images of the round-3 set 113 of 912 `continue;` were bound to the wrong loop (fd ELF 7, fd PE 58, libFuzzer 14, Lua 20, rg PE 14); none are, and every `goto` has its label. An access to a frame slot at a computed index, `x[k & 3]` on a stack array, printed `((uint32_t*)rsp.1)[rdi.1]`, a second name for the slot `local_0` already names and one nothing in the text defines; it is `((uint32_t*)&local_0)[rdi.1]`, and a slot only such an access names is declared. The slots past it that the index can reach keep their own names: where the array ends, the bytes do not say.
**What is verified is written down, and the gate holds it to its test.** `docs/verification/ledger.toml` lists each statement a reader acts on with the source outside the tool that checks it, the test that does, and the numbers; `scripts/gate.py` fails when a claim marked verified names a test that did not pass in that run. ROADMAP's ✅ now means built, and an item is verified only where it cites the ledger. Known wrong answers are listed there too, as `false`.

**An annotation is about the image it was made on.** Every native target shared one map of records keyed by address, so a rename made on one image was printed as the name of whatever another image held at that address, unflagged. Each native image keeps its own records now, under the digest of its file, read once and kept by path, size and modification time; `--pid` is identified by its main module's file on disk, so it is the same image `--file` names. A write with no image named and no session is refused (`no-image`), and a target whose file cannot be read refuses a write with why. Records made before this are **unbound**: `annotate list` shows them as `unbound`, they apply to no image, and the new `annotate bind --file <image>` binds them. Records stay keyed by absolute address: a process the loader placed elsewhere (ASLR) has them at the wrong addresses, a known limit.

**`find` and `strings` read the sections an image does not load, and list their hits apart.** They said they read every file-backed section and left out each section without `SHF_ALLOC`: `GCC: (` in `.comment` was `count: 0`, and `strings --section .comment` refused as no such section. Such a section has no address, so its hits are in a list of their own, `unmapped`, by file offset, with `unmapped_sections` saying which were read; the rows that were there keep their shape and hold loaded addresses only.

**`profile` says when the IL2CPP metadata beside an image is a version `il2cpp metadata` does not read.** It named the version and said nothing, and the command then refused the file. A version outside 16..=31 is an advisory against `il2cpp metadata`, from the one statement of the range the reader refuses by.

**Clearing an annotation where there is none makes no record.** `annotate name --addr A` with no value at an address with nothing wrote a record with a history entry from nothing to nothing, and `annotate list` counted it. A clear at an address with no record changes nothing and writes nothing.

**`rtti scan` of a PE that finds no MSVC RTTI says the GNU ABI's is not read.** A PE built by mingw holds Itanium `_ZTV`/`_ZTI` objects, which this reader does not read on a PE, and was answered `count: 0` alone, the shape of an image with no class. Where nothing is found on a PE, `not_read` says so.

**`profile` counts `.pdata` functions, not entries; `function discover --pdata` refuses `--arch`.** `pdata_functions` was the table's size over 12, every continuation entry a function of its own: 2 512 and 1 930 on two system DLLs whose functions are 2 504 and 1 920. It counts through the table `function discover --pdata` reads. `--arch` beside `--pdata` was accepted and changed nothing, since the table is read in the layout the image's header states; it is refused.

**`ir slice` refuses a register that is not one, and a place outside the function.** `--reg zzz` and `--at` an address the function does not cover answered `ok: true` with no nodes, the shape of "nothing computes it". They are refused as `unknown-register` and `not-in-function`.

**`find` over a whole image finds bytes that run over the seam of two sections.** The sections were searched one at a time, so eight bytes over the end of `.note.gnu.build-id` and the start of `.interp`, one run in memory and in the file, answered `count: 0`. A match that starts in a section runs on into the bytes that follow it in memory, and is listed under the section it starts in; a window or a section named is still searched alone.

**`lua seedscan` says how many of its hits chance gives.** A process that draws no random number at all gave 24 "seeds" for a four-step sequence, listed as found. A sequence of `n` draws in `0..k` matches a word that is not the seed about once in `k^n`; the answer now carries `chance`: the words tried, the matches expected by chance over them, and whether that is below the stated bound of 0.01, the only case where a hit is a finding.

**`ir deobfuscate` calls an instruction junk only where its lift changes nothing.** `mov eax, eax` on x86-64 clears the upper half of `rax` (a function returned `100000002` without it and `2` with it, run on the processor) and `add eax, 0` writes the flags; both were reported as junk from the shape of their text. A self-move or an arithmetic identity is junk now only where every statement the instruction lifts to gives a register its own value.

**Text is found in UTF-16 too: `concept grep` reads a UTF-16 file, and `xref string` finds a wide literal.** `concept grep` read a file as UTF-8 or as runs of ASCII bytes, so a UTF-16 file holding the term was not listed; it reads a file whose byte-order mark says UTF-16 as UTF-16, and a binary file's UTF-16LE runs beside its ASCII ones. `xref string` looked for the query's UTF-8 bytes only, so a `u"..."` literal returned by a function answered `count: 0, found_unreferenced: 0`, the shape of "not in this image"; it looks for the UTF-16LE form too (for a query of two code units or more), and a hit there says `encoding: "utf16le"`.

**An ELF with no section headers is read where its loader places it.** The loader reads program headers and never a section header, but the reader placed only sections, so on such an image `mem read` said "address not mapped" inside a `PT_LOAD`, `mem span` read nothing, and `find` and `strings` answered `count: 0` over a string the file holds. It is placed by its `PT_LOAD` segments, and `find` and `strings` read those segments (`segment N`). What a section's name finds is said not to be read: `function eh` no longer says the image has neither `.eh_frame` nor `.pdata` when it has a `PT_GNU_EH_FRAME`, and `profile` says which commands find nothing for that reason.

**`stack backtrace` of one thread says the others were not walked.** `thread_count: 1` beside `threads_in_process: 2` still read as a process of one thread. An answer that walked fewer threads than the process has states it in `not_walked`: how many, and that `--all-threads` walks every one.

**`sig gen` on an image that names no function refuses, saying which names were not read.** A mingw PE whose names are in its COFF symbol table, which is not read, answered `functions_total: 0, emitted: 0, ok: true` while the image holds over a hundred functions: a library of nothing, stated as built. A signature is a function's name keyed by its bytes, so the command refuses with `no-named-functions` and the tables the image states that this reader does not read.

**`sig validate` blesses only samples that differ and a pattern that fixes a byte.** Three copies of `48 89 e5` blessed `48 89 e5`, and `?? ?? ?? ??` was blessed over three samples it matches as it matches anything. The bar of three is counted in samples that differ from each other, and a signature with no fixed byte is refused, each with the reason.

**A function the x64 exception table splits over several entries is one function.** A compiler may continue a function in further `RUNTIME_FUNCTION` entries flagged `UNW_FLAG_CHAININFO`, each pointing back to the one it continues. Every entry was read as a function of its own: `function discover` listed each continuation, on both paths, and counted it in `meta.total`, and the function ended where its first entry ends, so `decomp pseudo` dropped the rest of the body while reporting its end as stated. The table now has one reader, which hands out a function only from a root entry, with every continuation whose chain ends there (nested chains followed) as a part of it. Its end is where the code running on from its start ends; a part elsewhere is listed as `detached` beside the function, folded into its graph the way a `.cold` partition is, and `why` places an address in it in the function, under `in_part`. Against `llvm-readobj --unwind` on two MSVC-built x64 runtime DLLs (2 512 and 1 930 entries, 8 and 10 of them continuations): listed continuations 8 and 10 before, 0 now, on both paths; `decomp pseudo` end addresses of the 4 and 5 chained functions 0 right before, all now. `function discover` on the Lua and libFuzzer ELF builds of the rule-accuracy corpus is byte-identical (24 images). A continuation whose chain reaches no root entry of the table is no function and is folded into none.

**`function discover --pdata` applies `--start`/`--size`.** The window was accepted and ignored without a word, so a page of the whole table came back as the window's; it now lists the functions that start in the window the default path resolves, and refuses one that resolves to nothing.

**A signed condition is signed, after a register `inc`, `dec` or `neg` and at the word.** Those keep their result as the flags, which answers `je`, `jne`, `js` and `jns` and nothing that reads the overflow or the carry: `jg` after `dec` printed `/*cond(jg)*/`. What a condition reads is the operation's now, the result for the zero and the sign, and the carry still not after `inc` or `dec`, which leave it alone; the processor agrees on every boundary value at both widths, `dec` from the least value under `jg` and `inc` to it under `jl` among them. And `test %rsi,%rsi; jle` printed `rsi <= 0x0` of a `uint64_t`, which C compares unsigned, as `rsi == 0`: a signed order at the word casts each side that is not already signed, `(int64_t)rsi <= 0x0`.

**What the bytes settle is said: a shifted constant's width, a conversion's, a signed high half, a zeroed vector register.** `mov eax,1; shl rax,cl` printed `0x1 << n`, which C shifts as a 32-bit `int`; it prints `(uint64_t)0x1 << n`. `(int)d` is `cvttsd2si eax`, whose answer out of range is `0x80000000`, and printed `(uint32_t)__cvttsd2si(d)`, the 64-bit conversion's (for 3e9, `0xb2d05e00`): a 32-bit destination's conversion is `__cvttsd2si32`, and the emulator answers each at its width and rounds `cvtsd2si` to nearest-even, where it had truncated. A one-operand `imul` was left as `/*imul rsi*/` where a value belongs; it is `__mulh`, the signed high half, beside `mul`'s `__umulh`. `pxor xmm0,xmm0` read as `xmm0 ^ xmm0`, the value the caller left, and printed `/*from caller*/xmm0.0 ^ /*from caller*/xmm0.0` for a sum's `0.0`; a vector xor of a register with itself is zero. The behaviour oracle's prelude defines `__umulh`, `__mulh` and `__cvttsd2si32`.

**An indirect jump nothing was read for is said, and one with the frame given back is a call.** An i686 `switch` whose table is reached through the PIC base printed `if (k > 10) return -1;` and then each case's `eax = 0x64; return eax;` in a row at `quality` 1.0: the arm holding only `// indirect jump (unrecovered)` was empty to the structurer and went whole, and the cases read as the statements after it. The mark is a statement now, counts against `quality`, and a block no branch the engine read reaches starts with `// no branch the engine read comes here: <address>`. A `jmp` through a register or memory with the stack pointer back where it was at entry, and an address that is not read out of a table, is a tail call through a pointer: `return (*rax.3)(rdi, rsi.2);` with its arguments as for a call, where an object's method slot printed as an unrecovered jump and every argument written before it was dropped as dead. On i386 the arguments are the caller's slots it rewrites. x86 only: where the return address lives in a register, nothing here shows it intact, and the mark stays.

**On i386 a function takes what it reads off the stack, and a call is given what was pushed for it.** The 32-bit convention passes no argument in a register, so every 32-bit function said `()` and printed `*(esp.0 + 0x4)` where the source has `a`, every call printed `f()`, and every push was one more write to `local_neg_4`: `function summary` said `params: []` on 14 of 14 functions with stack arguments. A load of a slot over the return address is now a parameter, `argN`, by its offset from the stack pointer at entry whichever version of it, or copy, the instruction names it by; a tail jump passes the slots it did not write on to its callee, which says how many it takes; and a call is given the words stored at the stack pointer it calls with, as many as its callee takes, a `printf`-family call by its format, a `double` and a `long long` as two words. On the way, clang's `call 1f; 1: pop %eax` is a push and no call, an offset wraps at the word (gcc's `main` reads through `ecx - 4`, which read as four GiB up asked for a billion arguments), and `lea` into the frame is a frame address. Against DWARF, the words each function takes, on 32-bit builds: Lua by gcc -O2, of 538, exact 0 to 403, too many 0, too few 34, unspecified 538 to 101; held out, Lua by clang -O2, of 521, exact 0 to 392, too many 0, too few 58; zstd by clang -O2, of 269, exact 3 to 196, too many 0, too few 44. What is still too few is a 64-bit value read in halves, a callee behind an indirect jump, an argument read with the x87; what is unspecified is mostly gcc's register convention for a local function, which this does not read. The audit's fixtures: 11 of 14 functions list their parameters on i386 and on PE32; the three that take a `float` or a `double` read it with the x87, which is not lifted. On x86-64 a register passed on untouched was already counted (`return inner(a, b)`); the five 64-bit images keep every score, and on the two PE images one callee each gains the two arguments it stores at entry through a frame pointer set by `lea` (objdump: `mov %rdx,-0x8(%rbp)`, `mov %r8,-0x20(%rbp)`), in 33 and 28 calls.

**A 32-bit import stub has its import's name, and an `exit` wrapper does not return.** A 32-bit machine names a slot by its absolute address (`jmp dword ptr [0x40724c]`), and only `[rip+disp]` was read as one: every PE32 import thunk and every i386 PLT stub of a fixed image was a nameless `sub_`, and `function summary` said `returns: true` of `NR_exit`, `NR_abort` and the functions that call them. It also did not ask a callee of the image's own whether it comes back, which a decompile does. On `oracle/summary/returns.c` (gcc and clang x64, gcc i386, mingw PE32, 52 functions) every answer is now the source's; before, 8 were wrong. The reader now decodes i386 PLT stubs, through an absolute slot and through `ebx` (the address `DT_PLTGOT` states): a position-independent i386 build of it went from 4 wrong to none, and `imports` lists the stubs as a reach as `llvm-objdump` names them, on two new fixtures. On the measured PE32 images 31 thunks now carry their import's name (`strlen`, `__acrt_iob_func`, as `nm` has them) and 59 of 102 decompiled bodies changed by it.

**An undo that fails part way says what it changed.** `patch undo --force` over a page that takes no write put back 4 of its 8 bytes and said only that the write failed; it now says how many changed, read back from the target, and that the record stays applied for another `--force`, as `patch apply` does.

**`function summary`'s `writes_memory` is a store outside the function's own frame.** It was a text match on `mov ` and `[`: `mov (%rdi),%eax` was a store and `addl $1,(%rdi)` was not, and every `-O0` function wrote memory because its locals live at `[rbp-4]`. It now reads the stores of the lifted body: one the stack-pointer tracking places at an offset from the entry stack pointer, through whatever register carries it, is in the frame; any other, and any instruction the lift kept verbatim that writes, is a write. What a callee writes is not counted, which `calls` and `has_unknown_call` say. On `oracle/summary/writes.c`, built eight ways (gcc and clang at `-O0` and `-O2`, i386, Win64), 63 of 160 answers were wrong and 3 are: an x87 spill on i386 is not lifted, and on i386 a pointer into the frame kept in a slot is not forwarded. The tracking now sees through i386's 32-bit cuts, an address taken with `lea` and a phi of one offset, which nothing on i386 was placed through before; no decompiled body changed on the five images measured.

**`ir manifest`'s `no-return` is the rule `returns` is, and that rule knows a stated end.** The flag counted `ret`s and tail calls, and said `no-return` of `jmp *%rax` with no table behind it where `function summary` said `returns: true`; it now reads the one predicate the summary and the whole-program fixpoint read. That predicate gains a clause: a body that reaches the end the image states (a symbol's size, an unwind entry) right after a call, with no `ret` or jump, does not return; a heuristic end gives no such answer. On five images, checked against `objdump` and the import tables, the 14 flags that changed were 10 wrong before and 4 wrong now: 3 PE import thunks to `exit`, `_exit` and `abort` on each of PE32 and PE64, and a `.cold` part ending in `__libc_assert_fail`, are now flagged, and three `__strcasecmp` variants that fall into the function after them no longer are; two `_start`s (`call; hlt`) and two `.cold` parts that are one `ud2`, which end in no call, keep their flag by the rule below.

**A trap does not return.** `ud2`, and x86's `hlt`, which faults outside the kernel, end their block with no successor (terminator `trap`), and the one no-return rule follows no edge from them; a call before `hlt` does not come back, as one before `ud2` did not. A `.cold` part that is one `ud2` and `_start`'s `call __libc_start_main; hlt` were read as returning. On the same five images and their stripped twins, checked against `objdump` and `nm`, the four flags lost when the rule became one are back, an i386 `_start` that was never flagged is, and no other flag changed. On five larger images, two C and C++ libraries and three Rust programs as ELF and PE, 14 flags came back (`.cold` parts that are one `ud2`, `_start`s, a panic routine that ends in `ud2`), each one `objdump` shows has no way back, and no other flag changed. `int $0x29`, the fail-fast a Windows program ends a path with, is a trap as well: no other system gives user code that vector, so it faults there. The one rule had read it as an `int` that may come back, and 12 and 14 functions of the two PE builds that end in it lost the flag they had right; they have it again, each without a way back by `objdump`, and no other flag changed. A trap ends the function only where filler follows it, the rule a call before a trap already had: cut at every `ud2`, a function with no unwind table lost the landing pad after it. In code that runs in ring 0 `hlt` comes back (`sti; hlt; ret`); nothing here knows which ring an image runs in, and such a function is read as not returning.

**A function nothing can follow out of is not said to return.** `function summary`'s `returns` was `true` of `__longjmp` and `_Unwind_Resume`, which end in an indirect jump with no table behind it, as if that were known. It is `{"unknown": true}` now, as `ret` beside it says it does not know, wherever no path is seen to return and one ends where nothing here can tell (that jump, an `int`, an edge out of the window, a body that runs off an end nobody stated); `true` still means a reachable `ret` or a tail call, and a jump through a pointer with the stack pointer back where it came in, its address not read out of a table, is a tail call (`return f(x)`); `__longjmp`'s `mov %r8,%rsp; jmp *%rdx` and a computed `goto` through a table of labels are not. `false` means nothing comes back. The `no-return` flag is the same rule and does not change.

**A call after a join is given what was stored for it.** On i386 a call's arguments are the words stored at the stack pointer it calls with, and that version was looked for up a chain of single predecessors, giving up at the first join; SSA puts a phi wherever paths bring different versions, so a join with none has one version on every path, and it is now the immediate dominator's. gcc's CRT main printed `__amsg_exit()` where `objdump` has `movl $0x8,(%esp)`, and two more once a call that does not return took an edge away. On the PE32 fixture 69 calls in 14 functions are given their arguments, all 46 immediate ones as `objdump` stores them, and nothing else in a body changed; the i386 ELF fixtures are unchanged.

**A body cut where reading stopped says so, and one whose extent the image states is read to its end.** A function past the 4 KiB window, with no extent stated, ended at its start + 0x1000 with `quality` 1.0 and no return, and with a stated extent every graph stopped at 8 192 instructions: `big_ret`, 0xf38c bytes by its symbol, ended at 0xf434 in `decomp`, `function summary` and `function trace` alike. Every graph now says how its end was decided (`end_by` in `ir build`: stated, heuristic, not asked, or cut by `bytes_ran_out` or `instruction_cap`), and a stated extent is decoded to its end, up to 1 MiB: `big_ret` is now 8 995 instructions to 0x104fc with its `return` (PE 9 001, i386 9 014). Where a graph is cut, `decomp pseudo` says so in its first line and in `cut`, and its `quality` is at most the share read of the stated extent, or 0.5 where none is stated; `function summary`, `function trace` (`not_followed.cut_bodies`, `truncate_reason: "cut"`) and `ir manifest` say it as well, and a cut function is no longer a `leaf`, `no-return`, or one whose clobbers are complete. A graph kept by an earlier build is not read as whole: the cache key carries the build, and an entry without `end_by` does not parse.

**What a decompile asks of an image's functions is kept between processes.** Since a body asks every callee what it takes, what it gives back and whether it comes back, `decomp pseudo` took twice as long, and the command line asked them all again for each function. The answers are now kept in `.n0x/answers-cache/`, one entry an image, keyed by its bytes, its names, the decoder and the engine's build; `project cache --clear` removes them. On 40 functions of one PE, the least of three runs each, on a shared machine: a function not yet viewed in an image already asked about, median 0.149 to 0.066 s, p90 0.495 to 0.213 s, max 2.63 to 1.72 s; a project's first call unchanged (0.167 and 0.166 s); a `serve` session's calls after a restart 0.037 to 0.019 s. The 40 bodies are the same, byte for byte. The same bytes read by another decoder (`--arch`) are another image here, also in one process, where they had shared these answers.
**`provenance trace` finds the writer the image states.** On an unstripped PIE it said "no recovered function covers" a write in `late_writer`, which `.eh_frame` and the symbol table both cover, and named the instruction after the write: the function sits unaligned after one ending in a `jmp` and is named only by `pthread_create`'s argument, and the command searched with an empty context. It now searches with what `function discover` has, through one definition for the CLI and MCP doors, which each had their own; the write itself is named. With no function found, the answer says `instruction_va` is the trap's address.

**`jmp *%rax` is not a leaf.** `function summary` said `has_unknown_call: false, clobbers_complete: true`, and `ir manifest` flagged `leaf`, on a function that ends in an indirect jump with no table behind it: a tail call through a register as far as anything can tell. Both now count it.

**A stack walk goes on past a call that does not return.** After such a call the return address is the next function's first byte, and the walk took that function's unwind rule: on a thread in `deep1 -> deep2 -> deep3 -> pause` it printed a made-up `{rip: 0x801000}`, in no mapping, and stopped at 5 frames where gdb gives 8. A caller's rule is now the one at its return address less one, the call; the same thread gives gdb's 8 frames, address for address. A return address outside every module that cannot be read ends the walk and is not printed. `stack backtrace` also says `threads_in_process`: `thread_count: 1` on the main thread of a process of two read as a process of one.

**A failed write says what it changed.** `patch apply` across the end of a mapping read 4 of its 8 old bytes, wrote 4, failed, and took back its record as "nothing was written": the 4 bytes stayed changed with nothing to put them back, and `patch dry-run` had said `wouldChange` of 8. Both now read the old bytes whole, across adjacent mappings, and refuse with "only 4 of the 8 bytes" before writing. A write that fails part way after that keeps its record and says how many bytes changed, read back from the target. `mem write`, unjournaled by design, says the same count in its `write-failed`.

**A wait says why it ended.** `debug await-hit` and `debug watch` said `timed_out: true` whenever they came back without a hit: for a target killed half way through, for a watch on an address no mapping holds, and after 569 hits `--exclude-rip` set aside without a count. The answer now carries `ended` (`hit`, `timed-out`, `target-exited`) and `timed_out` is true for the deadline only; a watch on an unmapped address is refused (`bad-addr`) as `await-hit` refuses it; `excluded_hits` and `condition_misses` count what a filter set aside. On Windows the wait now ends when the process exits instead of at the deadline (not run on Windows yet).
**A plugin's deadline starts when the plugin does.** Serializing the request is the host's own work and was counted in the plugin's 10 s, so a plugin that answers at once could be reported as timed out when the request was large: a debug build took up to 2.8 s to serialize 8 MiB on a loaded machine. The clock now starts at the spawn, for `plugin run`, the registry's `plugin.<name>` and the pipeline's plugins alike.

**A `printf`-family call shows its format and what the format asks for.** It printed no values, a stack argument as one more write to a local, and a short format as `(void*)0x4027`. A format this image holds is read wherever it starts, its conversions are counted, and the call takes that many, registers by the convention and then the stack. The format prints as text at the call, also where it starts inside a longer string. A positional `%1$d` or a `%Lf` is not counted, and the call stays as it was. Any import or function the image's tables name so, on x86-64 and AArch64 conventions; on a 32-bit stack ABI not yet. `decomp pseudo` only.

**A call to the image's own export through its PLT has that export's name.** `.rela.plt` binds the stub's slot to a function this image defines, and the call printed `sub_8BD0` for `luaL_checktype`. The name now reaches every answer that reads a call's resolved name.

**A body stops at a call that does not come back.** Calls to functions DWARF marks noreturn with code printed after them and no stop, on one C image: 96 to 16 of 137. `decomp pseudo` asks a direct call's local target, from its own graph and a few calls down, whether it ever returns, and the body no longer runs on past such a call into code that belongs to another path. The question has an answer only as proof: an exit that cannot be shown to end, a cycle, or running out of depth all mean it may return. Other commands keep the graph they had, since it says where a function ends for everything that lists one.

**A function that gives nothing says `void`, and one that cannot be known says so.** The lift returns the return register at every `ret`, and every call defines it, so nearly everything read as returning a value. Now a value out of a call asks that callee: void gives void, a value gives a value, and where nothing can be asked the signature prints `/*unknown*/` and `quality` falls by one mark. A `void` body prints `return;`, a result nothing reads prints no assignment, and a function that never comes back answers nothing about a value for those who `return` it. A value computed for the return and read by nothing else is one; a value something else also reads may be what was left in the register, and says `/*unknown*/`. On one C image, of 212 void functions 1 said void before and 1 now, 88 say `/*unknown*/` and 123 still a type; of 418 that return a value 6 moved from a type to `/*unknown*/`, and none says void. On a C++ image, void 6 to 7 of 99 said void and 49 `/*unknown*/`, values 57 to 52 typed and 5 unknown, none void.

**A call shows what it is passed.** The lift gives every call the whole convention, because the instruction does not say, and on one C image 2 643 of 3 090 calls printed more arguments than their callee has. What a previous call only left behind in a register is no argument now, and a call to a function in this image is cut to what that function takes, asked of its body. A call whose callee cannot say keeps what has a definition reaching it, and a position below that stays, marked as what it is: `f(/*from caller*/rdi.0, rsi.1)`. Arguments equal to the callee's DWARF count on that image: 378 to 2 598, more than it has 2 643 to 429, fewer 69 to 63. `decomp pseudo` only; `ir` and other commands keep the convention's list.

**A value that came in and is read is a parameter, through copies too.** `mov %rdi,%rbx; call g; mov %rbx,%rdi; call h` is a function reading its first argument, and the signature said `(void)`, since after copy propagation it is two calls with a bare `rdi.0`, and a bare register at a call was not counted because the lift passes them all. Now a copy that carried the value to a call counts, and a register passed on as it came counts where the callee is known to read that position, asked of its own body a few calls down. A register only pushed and popped back does not count. Exact parameter counts against DWARF on one C image: 421 to 629 of 649 (too few 225 to 17, too many 3 to 3). What a body reads of an argument or return register that is not in its signature prints as `/*from caller*/rsi.0`, and costs it `quality`.
**`xref to` and `xref string` read the addresses an instruction states, and i386 position-independent code.** A fixed image's code names data by a value (`mov edi, 0x402010`), a PE32's by an absolute operand its base relocations name, and i386 PIC through the register a PC thunk sets to the GOT; each was `count: 0` or `found_unreferenced` with the instruction right there. They are rows of `kind` `immediate` and `pic_relative`. An address outside the image says so, and `xref from` says it read one instruction.

**`rtti scan` and `function layout` read a stripped C++ ELF.** The scan was driven by `_ZTV` symbols, so `strip` took every class with it, and both said nothing on a program whose typeinfo is all there. A class with no symbol is now read from the structure of its `type_info` (a word pointing at a mangled type's name) and its vtable (a word holding that `type_info`, after a zero no relocation writes), by relocation. **A symbol's answer does not move, but a stripped or partly hidden image gains classes**, so what `decomp` names by them moves on it too. `function layout` reads a method's class from the tables it is in where its symbol does not say, with or without symbols. An image with no RTTI stays empty; where the data could not be searched, `structure_not_read` says why.

**`ir explain` states a switch's bound from the guard of its index.** A loop's dispatch said `bound=99999` from a step limit above it, where the guard compares memory, and listed the cases past the table's end that bound let it read. It now gives the guard's bound and that many cases, or `bound=?`. The graph itself, and so `ir build` and `decomp`, still use the nearest comparison.

**`function trace` says what it left out.** `call [rax+8]` is `kind: "indirect"`, not `direct` with no target, and `not_followed` counts indirect calls and jumps, what is past `--depth` and what is past `--max-nodes`. **`truncated` is now true if any of them is not zero**: a walk that met an indirect call was `false` with everything behind it left out.

**`xref string` says unreferenced only of what nothing reaches.** A format reached through a longer string starting a few bytes before it, a suffix a linker merged, a string held by a word of data, and on a fixed image one an instruction states as an immediate were all `count: 0, found_unreferenced` with the code right there. Each is now a row: `string_offset` says where it lands against the text. A query now finds more rows on every image, and a query that appears inside other strings many times more; `found_unreferenced` counts past `--limit`.

**`xref` reads a jump table.** A case block showed one `ja` where 41 table entries land, and `xref from` at the indexed jump showed nothing. Each entry is now a row of `kind` `jump_table` from the jump, with its `slot`, on both sides; a guard of the index says how many there are (`jump_table_guarded`), and where none could be read the row says it was walked. `data.jump_table` says whether a jump's table was read and, if not, why, and `searched.jump_tables` counts what could not be. x86 and x86-64 only, as table recognition is.

**`xref to` reads the image's data, and a zero says what it is out of.** A C++ virtual method and a handler in a pointer table are called through a word of data, so no instruction names them, and `count: 0` read as dead code. Each word holding the address is now a row of `kind` `data_word` with its `slot`, `section` and `evidence`: an ELF relocation of any kind that gives an address (RELA, REL, RELR, symbolic, GOT, PLT), a PE base relocation, or `matching_value`, only a number equal to the address, listed only where a pointer looks no different (a fixed image); on an image that may load anywhere it is counted, not listed. `relative_entry` is an entry of a table relative to a base code takes. `data.searched` says what was read and which forms of reference were not looked for. **Other answers of `xref to` are unchanged; the rows and `searched` are new.** A window (`--start`/`--size`) or a source with no image reads no data, and says so.
**A scan says where it looked, and finds what lies across a seam.** `scan value`, `scan aob` and `scan group` answer with `searched`: the window named, or the set of writable mappings picked when none is, with the count and bytes of the mappings it leaves out; the stride a match was tried at; and any writable mapping that appeared while the scan ran. `exhaustive` is now true only when every byte of what `searched` names was tried: it said `true, total_matches: 0` about a process holding the value in `.rodata`, or at an offset the default `--align` steps over. Two adjacent mappings were read and searched one at a time, so a value across them was found by none of the three scans at any stride; regions that touch are now searched as one stretch. On `--file`, a window was read to the end of its first section and no further, and one starting between sections was refused as `nothing-readable` while holding data: it is now cut where the image's bytes start and stop, read whole, and its gaps are stated as not read, as on `--pid`.

**A scan of a file window answers in the shape a scan of a process does.** `scan aob`, `scan value`, `scan group` and `scan filter` on `--file` used to answer with their result and nothing more, on the ground that what a file holds does not change; they now carry `regions_scanned`, `regions_not_read`, `not_read`, `regions_read_short`, `read_short` and `searched` as well, and `exhaustive` is derived as on `--pid`: a reader that read only `matches` and `bytes_scanned` is unaffected, one that checked for exactly those keys is not.

**A list cut at its limit says how long it was.** `ir manifest` answered `count: 200` on an image with 1126 functions, `mem map` `count: 256` of a map of 440, and `function typeflow` and `function layout` `considered: 400` of 1126, with nothing saying the rest had not been looked at. Each, and `function summary`, now carries `total` and `truncated`; the entries themselves are as before. `mem map --limit 0` lists the whole map, where it listed nothing.

**The program carries the licenses of what is built into it.** `n0xis licenses` lists each library with its version and license, `--out <file>` writes the full texts, and a release has the same file beside its programs. Those licenses ask that their notice go with every copy, and no release so far had it.

**A published file no longer names the machine that built it.** A panic message states its source file, and for a library from the registry that was the whole path on the build machine: 237 strings in the Linux program of 0.3.9 and 283 in the Windows one, each with the name of a home directory. `scripts/release.py` now builds with cargo's `trim-paths`, and refuses a file whose bytes hold the home directory, the work tree or cargo's own folders.

## [0.3.9] — 2026-11-06

**Read this first: what to check again, and what is still known to be false.** Most of this release corrects answers that were wrong and looked right.

Decompiled bodies were measured by compiling each printed body and running it against its source, on 129 small C functions written for the measurement by someone who had not seen the fixes, three builds each, 387 bodies. Behaves like the source: 199 before, 295 now. Behaves differently: 109 before, 26 now. The harness declares names and repairs spelling, so these are upper bounds; 49 of the 387 compile exactly as printed.

**Check again what you concluded from an earlier release on:** the width of a memory access, a loop's first test or its count, a `switch`'s index, arithmetic on 64-bit values, or a `quality` of 1.0, which stood on false bodies. `scan value` for `i64` or `u64` past 2^53, where 0 matches was false. `rip` from `debug await-hit` on Windows, which was one byte past the address.

**Still false in this release, found by an audit on hard cases, and being fixed:**
- `xref to` and `xref string` can say 0 or unreferenced for what is referenced: an address held in data or a vtable, jump table entries, an absolute operand on 32-bit or non-PIE, a string inside a longer one. A count of 0 does not prove code is dead.
- `decomp pseudo` can cut a large function at 0x1000 bytes with no word, at `quality` 1.0, and prints `(void)` on a function that passes its arguments straight on. Call arguments and `printf`-family arguments are unreliable.
- `scan value` can say `exhaustive: true` with 0 matches: a value not at the default alignment, across two adjacent mappings, or mapped during the scan.
- `rtti scan` and `function layout` can be empty on a C++ ELF that has type information.
- `function summary`'s `writes_memory` is a text match and often wrong. `debug await-hit` and `debug watch` can say `timed_out: true` about a target that is gone. `ir manifest`, `mem map`, `function layout` and `function typeflow` can cut a list without saying so. `patch apply` and `mem write` can fail after part of the bytes changed.

**A release is run on a real Windows before it goes out, by one command.** `scripts/windows_sweep.py` runs every command the binary lists against its Linux twin and against a live target that prints what it holds, and each case ends in `passed`, `failed`, or `not-run` with a reason, with no reader in between. `release.py` reads the record back: a failure, a command with no case, or other bytes stop `--publish`, and what could not be run goes in the release notes.

**A killed `debug watch` or `provenance trace` leaves a way back.** Its debug register stays in the target's threads, and at the next hit the target dies. The watchpoint is now in the journal before it is armed, with its id on stderr, and `patch undo` clears it from every thread that still holds it, says how many, and leaves every other slot alone. It also did the same on Linux when stopped by Ctrl-C, `SIGTERM` or `SIGHUP`, which it did not handle there as it did on Windows: now it clears the register and detaches.

**A hit of `debug await-hit` on Windows is at the address the thread stopped at, as on Linux.** It said one byte past it, so `rip` and `relative_rip` named the middle of an instruction.

**A `pid` past `u32` in a capability's arguments names no process.** It was cut down to one that fits, and so read another process.

**Four refusals say what happened.**

- `find --size 0x400` is taken, as every other `--size` is.
- `analyze --pid` says what it takes, and no longer that it needs a PE: `--file` works on an ELF.
- A plugin whose path has a space, unquoted, is told to quote it, and no longer only that a file that exists cannot be found.
- `function discover --pdata` on an image with no `.pdata` says so, and no longer "address not mapped".

**A reader that has gone is not a failure.** `n0xis guide | head -1` used to panic with exit code 101, on both systems. A closed pipe now ends the run quietly with 0, also for `--pretty` and for a line of `serve`.

**`bundle extract --out \\?\C:\...` writes its files.** It failed with os error 123: the file name was joined on with a `/`, which such a path takes literally. Joined by the OS's rule, `out_path` now has a `\` on Windows.

**`function eh --pid` on Windows reads the process's `.pdata`.** It said neither table was present, while `profile --pid` counted 56 entries in it.

**`debug watch --kind execute --when` waits for the call it was asked for on Windows.** A miss resumed into the same fault, so 300 misses were spent in 0.6 s on one instruction,
and a site that runs 10 times a second was called "too hot". A thread now steps off with the Resume Flag, as on Linux. `--exclude-rip` on an execute watch had the same fault.

**A filtered `debug watch` that times out no longer can kill its target.** With hits passing, a thread that trapped in the moments before the detach was still in
the debugger's queue, and went back to the target as an unhandled single step: exit 0x80000004, 5 of 40 on a 10 Hz site. Every debugger command on Windows now takes
what is in the queue before it detaches. `debug await-hit` also hands the target's own exceptions back to it while it waits, as `debug watch` always did, where it
used to continue them as handled.

**A 32-bit target on Windows is refused by the debugger commands, before anything touches it.** `debug await-hit`, `debug watch` and `provenance trace`
do not understand a WOW64 process's traps: they answered `timed_out:true` after the target had run through the site, and then it died, 8 of 8. They now
answer `target-unsupported`, and the target keeps running.

**A debugger command can be stopped, and a killed one leaves a way back.** `debug await-hit` interrupted used to leave its `0xCC` in the code, and
on Windows the target died with 0x80000003 at its next pass. Now Ctrl-C, Ctrl-Break, closing the console, `SIGINT`, `SIGTERM` and `SIGHUP` stop every
debugger command through its own cleanup: the byte is restored, the debugger detached, and the answer is `interrupted`. A kill cannot be handled, so the
byte goes in the patch journal before it goes in the target, and `patch undo` restores it. `patch apply` and `patch detour` also journal before they write now.

**A number on its way to a target is the number written, or it is refused.** `scan value`, `scan filter`, `scan group`, `locate by-transition`
and `table pin` used to pass their values through `f64`. Past 2^53 a scan answered "0 matches, exhaustive" about a value the target held, or
named a neighbour it was not asked for, and a pin of 300 on a `u8` wrote 255. Each value now stays as written until its type is known: integers
are compared exactly, also by `in-range`, `increased` and `decreased`, and what the type cannot hold is `bad-value`. `value`, `min` and `max`
in a capability's arguments may be text as well, for a client whose own numbers are doubles.

- A `u64` past `i64::MAX` is printed as itself and no longer as a negative number.
- `scan value --type f32 --value 0.1` finds the `f32` nearest 0.1. It compared against the double, and found nothing.
- `--value inf` and `nan` are refused at the flag. They were accepted, and no comparison could match them.
**A decompiled body says more of what the bytes do.** These change the text of `decomp pseudo`, not what any other command answers.
**A decompiled body says more of what the bytes do.** These change the text and the `quality` of `decomp pseudo`. Two other answers change with them: `ir value-set` lists the new `old.N` values,
and `function typeflow` follows the pointers `rbp` now is where it is no frame.

- A memory access states its width and extension: `*(uint8_t*)rdi` for `movzbl (%rdi),%edx`, which printed as `(uint32_t)*rdi` and read as a
  32-bit load. A field reads `*(uint32_t*)&rdi->field_0x10`, a subscript `((int32_t*)rax)[rcx]`, and a local its plain name only where its
  declaration says what the access does. A write states its width the same way. The IR always had these; the printer dropped them.
- A `switch` selects on the version its table is indexed by. `and $7,%edi` then a table read printed `switch (rdi)` beside a correct `rdi.1`, which
  read as the unmasked parameter. Where the code subtracted from a value first, the labels are that value's: `case 0x61:`, not `case 0x0:`.
- A loop tested at the bottom prints as one. A header with statements printed as `while (c) { H; ... }` tested before `H`, which the machine does not:
  it read names only set inside the loop, and a countdown ran one iteration short. It is `do { } while (c)` where the back edge's copies allow, `while (1)`
  with its test in place where they do not, and `while (c)` only where the test really comes first and what it reads has been written.
- An operation prints so that C does it at the machine's width and kind. `movslq %edi,%rax; imul` printed `(int32_t)rdi * k`, which C multiplies in 32 bits, and
  is `(int64_t)(int32_t)rdi * k`. An arithmetic shift says `(int64_t)x >> n`, where it printed the same line as a logical one. `js` after a narrow `cmp` reads the sign at that width.
- `rbp` is a frame only where the function set it from `rsp`. Elsewhere it is a register like any other: `cmpq $0,0x18(%rbp)` on a heap object printed `local_18`,
  and a write through it that nothing in the function read was removed as a dead local, so the body lost a store the machine makes.
- A branch after `add`, `sub`, `inc`, `dec` or `bt` prints a condition where it printed a comment. The carry after `add` is `sum < /*u*/ a`, `bt` is `((x >> n) & 0x1) != 0x0`, and
  `lock decq (%rax); jne` reads `old.1 != 0x1` beside `old.1 = *(uint64_t*)rax;`. A block only the unwinder enters tests the flags it set itself. Checked against the processor by value;
  what the operation does not say stays a mark: `inc` leaves the carry alone, and flags from a join have no one value.
- `quality` says what is in the body. It was the share of instructions lifted, and said 1.0 of a body with a condition left as a comment. It is now 1.0 less one `instruction_count`th for each
  instruction left as `// asm:`, each condition or value left as a comment and each name read that no line gives a value. **A client reading it sees a lower number on most bodies**, since most
  still read a register a call clobbered. It remains no statement that a body is right, and the `low-coverage` flag still reads the share lifted.

**One heavy query no longer ends an MCP client's session.** `n0xis-mcp` is now a small parent and a worker. Past the memory
ceiling, or at any other death of the engine, each request in flight gets a JSON-RPC error that says which (`-32001`
`out-of-memory`, `-32002` `engine-crashed`), a new worker takes over with the client's own `initialize`, and the next query is
answered. No request is retried, a crash loop ends the parent with its reason on stderr, and neither the client closing nor
the parent being killed leaves a worker behind. The parent never holds a whole response.

**`strings --limit 0 --min 1` fits, and no answer exists twice.** Rows are written as they serialize, from the kept list, instead of
being built as a tree of JSON values, twice, and then as one string. A 20 MB PE of 2 million rows went from refused at a 3.5 GiB
ceiling to answering in about 460 MiB. Every command now writes through a buffer, with its JSON unchanged byte for byte.

- A ceiling reached while an answer is being written no longer can append a second envelope to part of it: the ceiling is held off for the
  write and comes back after.
- The answer about an answer that cannot be serialized was itself not JSON. It is now, and it is a failure by exit code as well.
- A `RELR` table is counted before a word of it is kept, and one naming more words than the file holds is malformed. Its words
  came to 63 times the table, on a length a hostile file chooses.

## [0.3.8] — 2026-11-06

**A copy now learns of a newer release and installs it when told, from a manifest signed by a key in the binary.** Everything is written and
checked before anything moves, the new binary must run before it replaces the old one, and `update --rollback` goes back.

What this changes for a script: nothing. In a pipe there is no line and no request. In a terminal, at most once a day, this is the first request
the tool makes on its own, and it carries only the version; `update.check` or `N0X_NO_UPDATE_CHECK=1` turns it off.

### Added

- **`n0x update`: the tool offers, the user decides.** `update` installs a newer release, `update --check` only asks, `update --rollback` goes
  back, once, for one file. Every address is asked and the highest version that verifies is the answer, and `update.manifest_url`, when set, is the only address. A download is checked against a signed manifest (ed25519) and
  read back from the disk, and the new binary must answer `--version`, before anything moves, and each failure is its own refusal with the installed
  files unchanged. In a terminal, at most once a day, one line on standard error; in a script or a pipe no line and no request. The MCP server
  states its version and any newer one when a session starts, and makes no request. This is the first network client in the tree, in
  `n0xis-update`, linked by the two doors only.
- **`n0x config get` and `set`**, the user's own settings in one file in the user's configuration directory: `update.check` (on),
  `update.auto` (off) and `update.manifest_url`. A directory owned by another user is treated as absent, so `sudo -E` reads nothing of the user's.

## [0.3.7] — 2026-11-06

**A run stops itself at a memory ceiling and answers `out-of-memory` instead of being killed, `strings` cuts a Rust binary's literals apart, calls that do not return end their function,
and function discovery finds what follows a tail jump: on one program's PE release build 12 775 of 12 846 functions, up from 10 719, with no wrong starts.**

What an answer can change for a script: `strings` has `literal_cuts`, and on a Rust image more rows; `function discover` lists different functions on x86 and PE; `why` has `ended_by` beside `end`; a function's end moves where
a call does not return, and pseudo-C loses the false path after it; `lua strings` and `lua combo` answer undecided on one stray reference; a run past its ceiling answers `out-of-memory`.

Known limits, measured: an image with no FDE at all is still found at about half, because the gap sweep needs declared extents around it; arm64 and i686 position-independent jump tables are not recognized; a table that lies consistently is not caught,
21 015 silent wrong answers on that corpus (docs/VERIFICATION.md); `strings --min 1` on a large image still stops at the ceiling rather than fitting. Nothing here measures a function's decompiled body.

### Added

- **`strings` cuts a Rust binary's literals apart.** A `&str` has no terminator, so literals sit side by side and `strings` read
  `PLANTED_ALPHAPLANTED_BETA` as one string, `ok: true`. Where a reference states a length, in data or in code, a run is now cut there, and the row
  says on what evidence (`cut_by`). Only in an image that shows a Rust compiler built it (`literal_cuts`): rows on C and C++ images are unchanged. Exact rows
  on a program nothing was tuned on go from 287 to 578 of 1 094 literals, with 6 cuts the source's literals do not explain. Pseudo-C does not use this yet.

### Fixed

- **Functions after a forward tail jump were not looked for, and a `match` through a jump read as many functions.** Function discovery now tells a jump that
  leaves from one that stays, on x86 and PE. On ripgrep's PE release build it finds 12 775 of 12 846 functions against 10 719, with wrong starts 27 to 0; on a program nothing was tuned on, PE recall 99.85%
  to 99.99%, wrong starts 19 to 0. On AArch64, which does not yet recognize jump tables, only the sweep's stepping changes, which ends its odd addresses, and in one program lets it reach table cases
  it reads as functions (33 wrong starts added and 66 removed overall).
- **A call that does not return was walked past on a stripped image.** Rust calls its panics through a
  slot, and nothing said what they were: the function's end was one byte long, on the first `int3`, and a
  false path ran on through the pseudo-C. What follows a call now says so, with no name needed, in any
  language: a trap ends the block, and filler that nothing runs past ends the function. `why` reports the
  rule as `ended_by`. On x86-64 Rust images with no unwind table, on ripgrep, fd and parts of N0xis, ends
  long past the function go from 10 410 to 1 809 and short ones stay 1 319; on hyperfine, not used to tune
  this, release from 373 to 65 and dev from 595 to 106, short unchanged. The tuned C and C++ corpus gains
  one short end, and i686 goes from 821 long to 342.
- **A call through a relocated slot had no callee.** A slot in read-only memory that a relative
  relocation points at this image's code is now a call to that address: its name, its target, and
  `function noreturn` sees through it. A slot the program can write stays unknown, because the word is only
  what the variable starts with. Checked against `readelf` on ripgrep: 20 471 of 20 471.
- **Rust's panics are known by name,** read demangled: `core::panicking` and
  `alloc::alloc::handle_alloc_error`.
- **One stray word could pick LuaJIT's string layout.** A word equal to a candidate base, in no Lua value, chose that layout, and `lua strings` and
  `lua combo` named a base for a string nothing referred to. It now takes two references, or one in a Lua value; less is answered as undecided.
- **A run that wanted too much memory was killed by the kernel, with no answer and a desktop alarm.** The engine now counts what it
  holds and stops itself at a ceiling, answering `out-of-memory` in the usual envelope: three quarters of the machine's memory, or
  `N0X_MEMORY_MAX`, and never more than three quarters of the tightest cgroup limit. Every allocation is counted, so a length read from a
  corrupted file is refused the same way as an answer that grew too large. `strings --limit 0 --min 1` on a 13 MB image reached 6.2 GB before;
  at a ceiling of 3 GiB it now stops with a peak of 2.06 GiB. It stops; it does not yet fit: that answer still takes gigabytes.

## [0.3.6] — 2026-11-05

**WebAssembly modules open from the command line, `why` and `contradictions` say where each fact came from
and where sources disagree, function discovery is measured on programs it was not tuned on, live scans go on
past what will not read, and `decomp` no longer dies on long chains or takes cubic time on many blocks.**

What an answer can change for a script: `--size` without `--start` is refused on a live target, a window
outside the image is an error instead of an empty success, an unnamed function has one spelling everywhere,
and `function discover` lists different functions on the same image.

Known limits, measured on Rust programs nothing was tuned on (docs/VERIFICATION.md, "Held-out Rust"): on ELF
with unwind tables recall against DWARF is 100% with 10 wrong starts in release builds; on PE release builds
recall is 90.9%, on one program 83.4%, with 86 wrong starts of 23 408; an image with no FDE at all is about 46%;
ends only the control-flow graph decides are wrong on 44.3% of such release functions. `strings` still joins
literals side by side on a Rust binary. Nothing here measures a function's decompiled body.

### Added

- **`contradictions`: every place in an image where two sources the engine reads disagree**
  (docs/design/WHY.md §6, item 1), the map of where to doubt. Four kinds, each always
  answered as checked (with a count and the sorts of source it compared) or not checked (with
  why): `end`, one start with stated ends that differ (an FDE or a `.pdata` entry against a
  symbol's size or a PDB length; two FDEs, two `.pdata` entries or two symbols of one start);
  `overlap`, two stated extents with different starts, one reaching past the other's start;
  `name`, two sources naming one address with no name in common, compared like with like (an
  ELF version suffix cut off, a mangled name as the qualified name it stands for, a
  WebAssembly name as the module states it; `compared_as` says the form); and `image`, the
  image reader's own contradictions, passed on. Each entry names both sources with their
  values, in `why`'s categories; the user's renames are counted apart, as `overrides`. Every
  value is the one a source handed the engine where it was read: the image layer now keeps
  every name and every stated length it reads for an address beside the first (which every
  lookup still answers with), and the name composition answers with all of them. Every other
  answer is unchanged, byte for byte, on 525 recorded images, and `why` on 1 681 addresses.
  Through the registry, so `serve` and an MCP client get the same answer. Checked against
  `objdump --dwarf=frames`, `readelf`, `llvm-readobj`, `llvm-pdbutil` and `wasm-objdump`
  (docs/VERIFICATION.md).
- **`why --addr <va>`: where each fact about an address came from** (docs/design/WHY.md, step
  1). For the function the address is in: every source that found its start — a declaration
  (`export`, `unwind` with its table, `.pdata` or `.eh_frame`, `pdb`, a WebAssembly `body`) and
  every rule (`after_declared_end`, `gap_sweep`, `call_target` with the first call that names
  it, `prologue`), not only the first; the one source of its end (`symbol_size` and whose,
  `unwind`, `body`, or `not_stated` with the control-flow graph's own end); and the layer that
  named it (`user`, `rtti`, `flirt`, `pdb`, `managed`, `image` with its table, `stub`,
  `fallback`), with every other layer that names it. A category, not a grade. Each source is
  recorded where its rule fires and carried to the answer: discovery keeps every source of a
  start, the function list kept on disk carries them (in a new format, under a new key, so a
  list kept by an earlier build misses rather than misreads), and the composed name layers say
  which of them answered. `function discover` and every other answer are unchanged, byte for
  byte, on 525 recorded images. Through the registry, so `serve` and an MCP client get the
  same answer. Every `unwind`, `export`, `.symtab`/`.dynsym` and `st_size` claim, and every WebAssembly
  `body` claim, on 80 images checked against `objdump --dwarf=frames`, `llvm-readobj`,
  `llvm-nm` and `wasm-objdump`: 228 506 claims, none wrong (docs/VERIFICATION.md).
- **`imports`: what an image file needs from other images,** the same command for every format.
  Its libraries in the order the image states them, and each imported name with the library it
  is attributed to and how the image reaches it: a PE's import descriptors, each entry's name or
  ordinal and its slot; an ELF's `DT_NEEDED` libraries and every undefined dynamic symbol, with
  the library its version requirement names (informative: ELF binding is flat), the slots its
  `GLOB_DAT` and `JUMP_SLOT` relocations bind and, on x86-64, the PLT stubs that jump through
  them. `not_read`, instead of a list that reads as complete, for a PE that only a permissive
  parse opened, for a PE with a delay-load import table (which is not read), and for an ELF that
  is not an executable or a shared object (a relocatable object). Where a table is read in
  part, the answer says which part: a library whose PE import lookup table holds more entries
  than the PE parser returned (it skips an entry whose name lies in no section and gives the
  entries after it the wrong slots, so their slots are `not_read`), and an ELF's PLT stubs on a
  machine other than x86-64.
  Through the registry, so `serve` and an MCP client get the same answer. Checked against
  `llvm-readobj` and `llvm-objdump` on 16 committed images, three of them planted for it (a PE32
  importing by ordinal only, the library it imports from, and a shared object needing two
  libraries in a stated order).
- **WebAssembly modules open with `--file`** (docs/design/WASM.md stage 2): a third reader
  behind the format seam, over the stage-1 reader. A module's positions are its own offsets, and
  a function is its index with its body's offset beside it. `function discover` lists every
  defined function at its body with its exact extent, its index and its name as the module
  states it (the `name` section's, else an export's, verbatim: `Vec::push(int)`, `a-b`; else
  `func_<index>`), and nothing else, since the code section declares them all;
  `disasm --addr <body>` decodes the body's locals declaration and then every instruction, a
  call's callee by index (`target_function`) and a defined callee's body as its `target`, with
  the index of the function it is in beside the answer, and an offset where no instruction starts
  is `decode-failed`; `xref to` lists the direct calls and tail calls to a body and the `ref.func`s
  of it, `xref from` the function a call names, an imported one by its index alone, every
  reference with the indices of the functions it is from and to; `imports` gives each import by
  module, its kind, and the index that reaches it;
  `profile` adds a module block (identity, start function, exports of every kind with their
  index, memories with their index type, tables, data and element segments with where each is
  placed or why it is not, custom sections, and findings: a start function or an export naming
  an index past its space, a segment placed past its memory or table, which instantiation traps
  on); `strings` reads the data segments, wide text at its linear-memory alignment, and gives each
  string's place in linear memory (memory and address) beside its module offset, or `not
  placed` and why. Every command that needs the lift (stage 3) refuses a module with
  `not-lifted`, naming stage 3, `snapshot dump` refuses one (a snapshot records no format), and
  `--arch` naming another instruction set is refused (and `--arch wasm` on a target that is not
  a module, saying so). A component (preamble version `0x0d`, layer 1) is refused as a
  component, not as a core module of version 65549. Checked fact by fact against
  `wasm-objdump -h`, `-x` and `-d` (docs/VERIFICATION.md): on the modules built here from known
  source that wabt reads, and on the real modules found on this machine with no known source
  (rung 3), every one of their functions disassembled and compared; and planted modules: data and
  element segments placed by an imported global, which are answered as not placed, every way
  code names a function by index, and broken modules (an out-of-order name map, bodies of size
  0, indices past their space, a segment past its memory).
- **Annotations of a WebAssembly module are its own**: kept under the module's identity
  (`build-id:<hex>` of its `build_id` section, else `fnv1a64:<hex>` of its bytes) in
  `.n0x/annotations-modules.json`, so two modules in one project, whose code all sits at small
  offsets, never share a rename. `annotate name|type|comment|bookmark|list|rm` take the same
  optional target flags as `annotate show` (`--file`, `--pid`, `--snapshot`, `--remote-cmd`); with
  no target, or a native one, they read and write `annotations.json` exactly as before, and
  `annotate list` notes how many records the modules hold apart. With no target named, the
  target `attach` (or `serve`) holds is the one meant, a module's records its own. The MCP
  `annotate_set` tool goes through the registry and takes the same optional target, and
  `annotate_list` takes one too. A module's annotation answers carry `function`, the index of the
  function the record's position is in.

### Changed

- **A live window reads every mapping in it, and states what it did not read.** It was cut down to the
  writable mappings, and the rest dropped in silence: `scan aob --pid P --start A --size 8192` over a
  `r--` page then a `rw-` page read 4096 bytes, answered `regions_not_read: 0`, and missed a pattern in
  the first page. It now reads both, and a gap or a mapping with no read permission in the window is
  listed in `not_read` with the read's reason, where it used to count for nothing. A window wholly of
  those is `nothing-readable`. `find --pid` reads across mappings the same way, where it used to stop
  at the first and say `read_short`. The default set, with no window, stays the writable mappings.
  Changes a live answer only: a window of a file is one read, as before.
- **`--size` without `--start` is refused on a live target.** It was ignored, and the whole default
  region set was scanned: `scan aob --pid P --size 256 --pattern ...` read 348 160 bytes on the process
  it was measured on, and answered as if that was what was asked. `--start` alone was already refused;
  this now answers the same way, `bad-region` with `provide start with size`. Every scanner that takes a
  live window: `scan aob`, `scan value`, `scan group`, `locate by-transition`, `lua strings`, `lua
  combo`, `lua seedscan`, `ui locate`.
- **A window outside the image is now an error, not an empty success.** Asked about a window of a
  file that gives no byte, these answered `ok: true` with nothing in it, and answer the error
  `nothing-readable`, naming the address, as the same window of a process does. `scan value` saves
  nothing under `--save-as` then. A window that misses a snapshot in `find` and `strings` too.
  - `scan aob --file f --start 0x10 --size 64 --pattern 90`: before `{"bytes_scanned":0,"matches":[]}`
  - `scan value`: before `{"exhaustive":true,"matches":[],"regions":0,"shown":0,"total_matches":0,...}`
  - `scan group`: before `{"bytes_scanned":0,"field_count":1,"hits":[],"total_hits":0,"window":256}`
  - `find`: before `{"bytes_scanned":0,"count":0,"matches":[],...}`
  - `strings`: before `{"count":0,"min":4,"ranges":[...],"strings":[]}`

  After, each: `{"ok":false,"error":{"code":"nothing-readable","message":"nothing was readable: ...
  address 0x10 is not mapped in this source"}}`. A section with no file bytes (`find --section .bss`) answers the same. A `--size 0` window
  stays `ok: true`, since nothing was asked. `mem span` stays too: its question is what in the window
  reads, and `read: 0` of `size` says that.

- **The WebAssembly architecture is its own adapter crate, `n0xis-wasm-arch`, and the module reader sits
  behind `n0xis-sources`' `static-wasm` feature.** Stage 2 had made `n0xis-arch` depend on the format crate
  `n0xis-wasm`, and `n0xis-sources` pull it unconditionally into `n0xis-core`, which the boundary law
  (`scripts/check_boundary.sh`, CONCEPT §4) forbids; answers are unchanged.
- **Commands that sweep a whole code range hold one 1 MiB window of decoded instructions, not
  the range.** `xref to` (its reverse-xref index, and a scan over `--start`/`--size`), `xref
  string`, `bindings list`, `il2cpp icalls` and `analyze` decoded each range in one piece and
  kept every instruction, about 104 MiB of memory per MiB of code: `bindings list` needed
  1.73 GB on a library with 16.7 MiB of code, and a 32 MiB `.text` passed 3 GB. They now share
  one sweep that hands each instruction on and drops it with its window: 148 MiB for the same
  `bindings list`, 235 MiB for `xref string` on the 32 MiB `.text`, 396 MiB on 80 MiB of code;
  the index went from 789 to 140 MiB on a 7.6 MiB `.text`, and 1 389 to 554 MiB on 80 MiB.
  No answer changes: 121 outputs of these commands on ten real images and a planted one are
  byte-identical before and after (docs/VERIFICATION.md). `xref string` also sweeps the code
  once for all occurrences of the text rather than once per occurrence (112 s to 6 s for `%s`
  on 16 MiB of code).
- **The format seam, for the static path** (docs/design/IMAGE_FORMATS.md §5 step 3). The PE and
  ELF readers answer one `Image` trait with no default methods; a file is opened through one
  registry of readers; and one adapter, `ImageSource`, replaces the `StaticImage` enum and
  serves any image through the source seams. No answer changes: every fact the image layer
  gives the passes, and the answers of eleven commands, were recorded on 495 images before and
  after (42 committed ELF fixtures and 3 PE, 300 system ELF images, 150 PE32 and PE32+ DLLs) and
  are identical.

- **An unnamed function has one name, `sub_` and its address in upper-case hex, everywhere.**
  It was formatted in five places with two spellings: the function list, the `.pdata` list and
  the summaries wrote `sub_1400010A0`, and a callee in decompiled code and the decompiler's own
  signature line `sub_1400010a0`. Answers change where an address has a hex letter, in `decomp
  pseudo` (callee names and the signature line) and in `diff functions`: measured on 495 images
  (the format seam's recording), 3 233 lines of 306 images changed, every one of them only from
  `sub_<lower-case hex>` to `sub_<UPPER-CASE HEX>`, and nothing else changed.
- **`imports` states what each import is**: a `kind` on every reference — `function` or `data`
  from an ELF symbol's type (`STT_FUNC`/`STT_GNU_IFUNC`; `STT_OBJECT`/`STT_COMMON`/`STT_TLS`),
  `not_stated` for `STT_NOTYPE` and for every PE import, whose descriptor names code and
  variables alike — checked against `llvm-readobj`'s symbol types on the committed fixtures.
  `stated_by` gains `import_module` (a WebAssembly import's module).
- A file no reader recognizes is refused as `not a PE (MZ), an ELF (\x7fELF) or a WebAssembly
  module (\0asm)`; it was `not a PE (MZ) or ELF (\x7fELF) image`.
- For the crates' users: `DecodedInsn::len` and the IR's instruction length are `u32` (a
  WebAssembly `br_table` in a real module here is 525 bytes), and `DecodedInsn` gains
  `target_function` (an `IndexedTarget`: the index a WebAssembly `call`, `return_call` or
  `ref.func` names, with its body where it has one); `Arch` gains the required methods `lifting`
  and `indexed_function` (an `IndexedFunction`: the index and the body of the function an offset
  is in), and `pointer_size` is required and answers `Option<u8>`; `XrefEntry::to` is an
  `Option<Va>` (absent only for a call to an imported WebAssembly function) beside the new
  `from_function` and `to_function`, built by `n0xis_core::xref_entry`; `ExportInfo` and
  `FoldedExports` gain `index`;
  `Image::machine` returns its `Machine` by reference, whose pointer width is now an
  `AddressModel`; `Image` gains `start_coverage`; `Export::target` is an `ExportTo`;
  `ImageSource::is_64` is gone and `pointer_size` answers `Option<u8>`; `Ctx::with_stated_functions`
  takes the coverage beside the list; the annotation store's functions take a `Scope`.

### Fixed

- **`decomp` died with no answer on a long chain of one register or frame slot, and on deep nesting.**
  Propagation built one expression as deep as the chain, and everything that walks an expression
  recurses: a callee of 1 365 `add eax,1` took 2 to 4 MiB of stack in a release build, so a 5-instruction
  caller killed the process where the main thread has 1 MiB. Propagation now stops at 64 levels and the
  value stays in a variable of its own, while a chain of constants still folds to one constant. Every door
  runs its analysis on a stated stack of 256 MiB of address space instead of what the system gives, the SSA
  renaming walk keeps its own stack, and past 4 096 levels the structuring descent emits a labelled `goto`.
- **`decomp` took cubic time in a function's blocks.** 1 000 sequential `if`s went from 147 s to 0.7 s, 4 000 from
  past 200 s to 4.9 s, and 4 000 steps of one register from 70 s to 0.5 s, on planted shapes. On 694 functions of
  six system libraries, the biggest of each among them, every answer is the old one.

- **`lua combo` and `lua strings` read every string's base with one hardcoded offset, and a build with
  another header answered `count: 0`.** On a real process with `len` at 0x0c instead of the assumed 0x10,
  every base was 4 bytes low: 0 references at each reported base, and 564 to 827 per string at exactly +4.
  The layout is now decided from the process's memory. Each of 0x0c, 0x10 and 0x14 proposes a base for
  every string, and the one memory refers to most is used; `data.layout` gives the choice and each
  candidate's count. If memory refers to none, or to two alike, none is chosen and `object_base` is
  `null`, rather than one being picked. `--gcstr-len-off` still overrides, and says it did. `lua combo`
  reports `references` per target and tells apart a string nothing refers to and references that form
  no run. Measured on planted memory for each layout and on a real LuaJIT 2.1 GC64 (`len` at 0x14).
- **`lua strings` and `lua combo` listed strings no LuaJIT object could be.** Any small number followed
  by printable bytes counted, at any address: a real scan listed a target at an address not even 4-aligned.
  A string's base is now required to be 8-aligned, as LuaJIT's allocator gives it.
- **`scan filter --file` could never succeed.** It always answered `missing-region`, asking for a
  start and a size that the command has no flags for. A filter needs neither: it reads the addresses
  the saved scan holds. It now works, against the same image or another build of it, and states what
  it could not read, since saved addresses may not be in the file named now.
- **`scan value` said `exhaustive: true` having skipped regions.** The field meant only that
  `matches` was all of `total_matches`, where a reader takes it to mean nothing was missed. It is now
  true only when everything was shown and every region was read whole. `scan filter` and the report
  of `locate by-transition` answer the same way. Changes an answer about a file too: a `scan value
  --file` window running past the end of a section read short and said `true`, and now says `false`.
- **`scan aob --pid` stopped at the first region that would not read, and a scan that skipped
  regions could not be told from a clean one.** A mapped region whose first byte faults (a device
  mapping `process_vm_readv` cannot follow, a region freed since the map was read) ended the scan
  with `aob-failed`, with the pattern still ahead of it. The scan now goes on and states, beside
  `matches` and `bytes_scanned`: `regions_scanned`, `regions_not_read`, `not_read` (`start`, `size`,
  `why`), `regions_read_short`, `read_short` (`start`, `size`, `read`), each list capped at 64 with
  the counts kept. Regions are judged by what the read returned, never by path or kind: on a real
  process one device mapping read and the next faulted. When no region gives a byte the answer is
  the error `nothing-readable`. A process that exits or starts refusing the read is an error rather
  than an empty scan. The same rule now covers `scan value`, `scan filter`, `scan group`, `scan
  pointer-path`, `locate by-transition`, `lua strings`, `lua combo`, `lua seedscan`, `il2cpp
  classes`, `ui locate`, and `find` and `strings` on a process; most of them used to skip on every
  failed read, so a dead target read as nothing found. `mem span` and `strings` no longer end at a
  faulting page. `mem read` keeps its `read-failed` code, and now says `mapped but could not be
  read` where it said `not mapped` of a mapping with no read permission. Additive: an answer about
  a file or a snapshot is byte for byte what it was (85 comparisons on 5 images against the previous
  build). Measured on a planted target against the kernel's own answers
  (`crates/n0xis-cli/tests/scan_states_what_it_did_not_read.rs`); the Windows adapter's new
  classification passes under Wine 10 and has not been run on Windows.
- **Function discovery's measured wrong answers** (docs/VERIFICATION.md, "How often each rule is
  right", where every number here is generated, per variant and per codebase, and where the
  figures on code the fixes were not tuned against are held apart). `function discover`, `ir
  manifest` and the rest of what reads the list change answers on purpose. On the corpus these were
  found on, stripped C with no unwind tables, wrong starts 5 265 → 495, right ones 31 298 → 43 258,
  precision 85.6% → 98.9%, recall 66.5% → 91.9%; with unwind tables, wrong 1 197 → 0. On six public
  codebases held out from the tuning (lz4, nginx, ninja, LevelDB, RE2, tmux; ELF on three machines,
  and PE through mingw), measured once on the final engine: the same stripped C, wrong 4 534 → 147,
  precision 82.8% → 99.4%, but recall only 65.1% → 71.8%, because a program exports little; with
  unwind tables, wrong 3 964 → 3. No declared source gave a wrong start or end on either. The lists of
  152 of the 495 images of the seam corpus change, and nothing else does (decompile, disassembly,
  xref, strings and RTTI answers: 0 differences); what left those lists is almost all `lea` padding,
  by objdump.
  - **An ELF `STT_FUNC` symbol with a size, in code, is a declared start,** source `symbol` with its
    table. The 10 634 functions a stripped file's own `.dynsym` named and the list missed are
    found. Where a size and an FDE disagree both stay, and `contradictions` names the two ends.
  - **i386's alignment padding was listed as a function** (`lea 0x0(%esi),%esi` and its family, after
    a declared end): 1 146 wrong starts with unwind tables → 0. What padding is is now the
    instruction set's answer, a required method of `Arch`.
  - **i386's `call next; pop` was taken for a call of a function:** 4 223 wrong starts → 0.
  - **`why` gave a control-flow graph's 4 KiB window as a function's end,** 722 times exactly there.
    It now says `{"cut": {"at", "read"}}`, not an end.
  - **The linker's FDE over a PLT section was read as a function** swallowing the stubs: 60 PLT
    headers listed and every wrong declared end (38) → 0. The cost, said: the 36 stubs that FDE
    happened to find are no longer listed.
  - **A function that signs its return address was listed 4 bytes in** (AArch64 `paciasp`): 48 → 0.
    **An entry pattern the code before runs on into is no entry:** `sub rsp` inside a function on
    x86-64 227 → 44, `stp` on AArch64 367 → 96, no true start lost. **A section's start brackets the
    gap sweep,** and a branch into filler means the code goes on.
  - A declared source is what the table says, not the truth: a planted lying FDE or symbol produces
    a wrong function, silently unless a second source speaks. Pinned by a test, and said in the
    ledger; not changed here.
- **A big-endian image's `.eh_frame` was never read, and the answers said it had none.** The
  reader took every length, CIE pointer and pointer field little-endian, so on a big-endian
  image the first length came out past the end of the section and no FDE was read: `function
  eh` answered `ok: true` with 0 functions, and `function discover`, `why`, `contradictions` and
  the control-flow graph's declared extents stated nothing from the table. `.eh_frame` and the
  LSDAs it points at are now read in the byte order the image's header states; the reader takes
  the order as an argument, so no caller can leave it out. On the big-endian AArch64 shared
  object of the seam corpus (`readelf --debug-dump=frames`: 14 FDEs) `function eh` goes from 0
  to 14 functions, every start and end as `readelf` lists them, and `function discover` from 2
  to 14 functions, all 14 with the FDE's end (its stripped copy the same); `why` at three of its
  functions said no listed function contained them, and now names the function and the FDE. On
  big-endian builds made here (clang 23, lld) of `oracle/sysv.c`, `oracle/cxx_this.cpp` and a
  file with `try`/`catch`: `function eh` 0 to 10 of 10, 0 to 11 of 11 and 0 to 4 of 4 FDEs,
  with 5 protected ranges where there were none, the same as each one's little-endian build;
  `function discover` 0 to 10, 0 to 11 and 3 to 4 functions, every one with its FDE's end. On
  a planted image whose LSDA has a fixed-size call-site table, reading the FDEs right and the
  LSDA little-endian would have given landing pads at `0x180103d0` for `0x103e8`. The
  little-endian answers did not move: 494 images and 30 modules of the seam corpus recorded
  with both builds (12 commands and the image facts each), `contradictions` on 524 of them,
  and `why` at 1 678 addresses, 0 differences.
- **A sweep over a code range picked up at the wrong place after bytes that do not decode.**
  The one linear sweep the section-wide passes read (the reverse-xref index, `xref to`, `xref
  string`, `bindings list`, `il2cpp icalls`, `why`, and the call targets `function discover`
  collects) stepped one byte past an undecodable instruction on every instruction set, and two
  when a run of instructions began on one. On AArch64 and A32 one byte is inside the next
  4-byte word: the sweep read made-up instructions out of the real ones' bytes and lost the real
  ones until three more decodes failed; on Thumb it read odd addresses. Each instruction set
  now states its step, and the compiler makes each one answer: a word on AArch64 and A32, on
  Thumb the width the first halfword states (2 or 4 bytes), one byte on x86; the step is the
  same wherever the bad instruction falls. Against `llvm-objdump` 23.1.1: on the 277 AArch64
  shared objects under `/usr/aarch64-linux-gnu` (889 235 instructions) nothing changes, because
  every word there decodes. On images built here with data inside their code (AArch64 with a
  constant table in `.text`, A32 and Thumb with their literal pools), instructions listed where
  none can begin go from 41, 329 and 455 to 0 (Thumb: odd addresses; inside a real instruction,
  458 to 0), the real instructions lost from 2, 320 and 329 to 0, 25 and 23 (the 48 left are
  VFP and `dmb`, which the ARMv7 decoder does not decode), direct calls
  found from 17 and 20 of 22 to 22 of 22 (A32, Thumb), and `function discover` finds one more
  function in each ARMv7 build, a real one. On x86 the sweep lists other instructions in 2 of
  478 images (two 64-bit DLLs: 149 gone, none an instruction `llvm-objdump` lists; 169 new, all
  of them ones it lists; four more images, each over 16 MiB of code, were not listed), and none
  of the answers recorded for 495 images changed. A Thumb
  `(bad)` from `disasm` is now as long as the encoding it starts (4 bytes for a 32-bit one; it
  was always 2).
- **`diff functions` decoded both files as x86-64**, whatever they declared: an AArch64 pair was
  diffed as x86 (`// asm: std`, `rax.1 = …` over A64 instructions), `ok: true`. Each side is now
  decoded as its own image declares, and `--arch` is checked against it like everywhere else.

## [0.3.5] — 2026-10-20

### Added

- **A WebAssembly reader and instruction decoder,** `n0xis-wasm`: every section, index space and
  instruction of the WebAssembly 3.0 binary format (typed references; garbage-collected types with
  recursion groups, subtypes, structures and arrays of packed fields; tail calls; exception handling
  with `exnref`, `try_table` and the tag section; relaxed SIMD; memory64 and multiple memories), the
  threads proposal (shared memories and the 67 atomic instructions) and legacy exception handling
  (`try`, `catch`, `delegate`, `rethrow`), and the `name` section with its field and tag names: 571
  opcodes, each instruction with its file offset. What `clang -pthread` and `clang++
  -fwasm-exceptions` (both exception encodings) emit reads without a finding. Checked on 14 modules
  built here from C, C++ and text: every instruction the text states (2 947, none different; every
  opcode used, and every immediate of two indices stated with two different values); 12 292
  comparisons with `wasm-objdump` and `wasm-tools print` and 5 496 with V8's disassembler, every
  disagreement (15 and 3) a printing fault of the tool, settled by a third source; 96 planted modules
  judged by three validators and a decoding-only judge; 10 496 modules putting every byte at each
  module-level decision point, where the reader, `wasm-tools` and V8 agree except on proposals the
  reader does not read; and 52 198 corrupted copies with no stop and no single allocation above 96
  times the input's length. Library only for now: the module does not yet reach the pipeline or the
  command line.
- **32-bit ARM loads, stores and `pc` lift.** Every A32 and Thumb single load and store (each
  width and sign, every addressing mode, `ldrd`/`strd`), `ldm`/`stm` in all four modes, and
  reads of `pc` (the instruction's address plus 8 in A32, plus 4 in Thumb, aligned for literal
  loads and `adr`) are now lifted, where they were `asm`. A literal-pool load reads as a load
  from its address (`*(uint32_t*)(0x2194)` for `ldr r0, [pc, #0x18c]` at 0x2000, not
  `pc.0->field_0x18c`). Checked against llvm-mc
  over every form that lifts (0 rejected, 0 different), and against qemu's ARM emulation on
  101 functions (4 040 of 4 040 answers).
- **Names and function lengths from a PDB.** A PE image whose CodeView record names a program
  database is named from a matching one in every command: each function's name, and its
  length where a procedure record states it, so a static function with no export, no public
  name and no unwind entry is named and bounded. A PDB matches when its information stream's
  GUID and its debug-information stream's age equal the image's record. The information
  stream's own age is not the one: on five system DLLs and their vendor's public PDBs it says
  2 to 4 where every image says 1, so matching on it would have refused all five. A PDB of
  another build is never used. It is looked for beside the image, at the path the linker
  wrote, and in the project's symbol store (`.n0x/symbols/`, a symbol server's layout);
  `symbols add` keeps one there after checking it, and `profile` says which was used or where
  it looked. Checked on a PE and PDB built here from known source (every name, address and
  stated length exact) and on those five DLLs against `llvm-pdbutil`: all 18 927 function
  addresses listed, each named as `llvm-undname` reads it but for spelling (59, each
  inspected). A corrupted PDB is an error, never a crash: the tests read 2 000 corrupted
  copies, and the first run caught the reader panicking on 9 (unchecked arithmetic on sizes
  read from the file; it now builds with overflow checks and every call into it is guarded).
- **32-bit ARM media instructions decode and lift.** The decoder crate implements none of the
  A32 media class, so `uxtb`, `sxth`, `ubfx`, `pkhbt`, the parallel add and subtract and the
  dual multiplies read `(bad)` and cut a function short. That class and the
  halfword multiplies are now decoded here, accepted and rejected exactly as llvm-mc does over
  every word at `AL` and a stratified sample under the other conditions. Extends, bitfields,
  pack and the halfword multiplies lift, checked against qemu's user-mode ARM emulation
  (8 352 of 8 352 answers); the rest stays `asm`.

### Fixed

- **The README and the community roadmap said the MCP server has 25 tools; it lists 27.** A test now
  asks the server over `tools/list` and fails where a document states another number.
- **C++ classes were listed at the wrong vtable address in 32-bit images and in classes with virtual bases, and their bases were reported as none where the image does not say.** An ELF's pointer width is read from its header; every ELF used to be read as 64-bit. On 32-bit shared objects of a test program the scan found 2 of 7 classes, each 8 bytes past its vptr, and none in the executables; on 32-bit `libstdc++.so.6` all 132 classes it listed were at the wrong address. A class with virtual bases is now refused and counted rather than listed two pointers past its `_ZTV`, as 27 of the 179 classes of `libstdc++.so.6` were at either width. The image shows it by a VTT, by its table's offsets, by where the class's own `type_info` sits, by a `type_info` with a virtual base, or by which words the loader relocates. A class built without RTTI whose virtual base shares its vptr is refused too (`refused_first_slot_empty`); it had been listed, and its vftable saved, 12 bytes before its vptr on 32-bit images and 24 on 64-bit. So is a class whose first slot is not code; a method in another executable section now counts as code. Bases are read from each class's own `type_info`, and where the image cannot say, `bases_unknown` gives the reason instead of an empty list. All 179 classes of `libstdc++.so.6` had been reported with no bases, and 105 of the 269 of `libQt6Gui.so.6` have a base in another library (`base-not-named`). On 32-bit ARM a slot holding a Thumb method is no longer named at its odd address, where `analyze` had saved ten such names. A big-endian ELF is refused with `big-endian-image` by `rtti scan`, `analyze` and `decomp pseudo`; the last refuses even an image with no C++ in it, which it used to decompile correctly. Reading the ELF class had also made a 32-bit image of a machine this build does not decode (MIPS, PowerPC) disassemble as 32-bit x86 rather than 64-bit; such a header is now refused without `--arch` by every command that decodes, `profile` included, while `find` still searches it. On 474 system shared objects, 22 068 classes are listed the same before and after the last of these rules.
- **A virtual call could be resolved to a method the program does not run there.** A call through `this` or a parameter is now resolved only when no class may derive from the declared class: where any class's bases are unknown every class may have a subclass, and in a shared library every class may, in the program that loads it. On a test program, `Base::h` called on a `Derived` had been resolved to `Base::g`, where the processor runs `Derived::g`; in a test library, `Plugin::drive`'s call had been resolved to `Plugin::run`, where a program linked against that library runs its own `My::run`. A class the object was built with names it only at calls that construction dominates and that no other construction reaches: a call on the branch where the object was not rebuilt had been resolved to the class built on the other branch. Slots are read at the image's width. Over every function with an indirect call, resolutions on `libQt6Gui.so.6` go from 99 to 3, and on `libQt6Widgets.so.6` from 235 to 32. These cases are still resolved wrongly: an object rebuilt inside a `try` and called after the `catch`; an object rebuilt by another function and reached through `std::launder`; a class whose own vtable the scan refuses, built over its base; and the indirect branch of a compiler's own speculative guard, which is named for the one method it never calls there. A class an executable exports, derived from in a plugin it loads, is not measured.
- **A file changed in place was answered from the old file's cache.** The project's CFG and decompile caches were keyed on the file's name, the decoder and the function's own bytes, but a decompile also reads vtables, strings and jump tables from elsewhere in the image. A file rebuilt at the same path with that function unchanged got the old answer until `.n0x/decomp-cache/` was deleted by hand: a devirtualized call stayed unresolved after the vtable slot it reads was filled in. Each key now includes a hash of the whole file.
- **A plugin that never replied hung the host.** The 10 s deadline now covers the whole exchange
  with a plugin, from writing its request to its exit; a plugin past it is killed and reported,
  where one that read its request and then slept hung the command for good (still waiting after
  60 s, measured). A reply is bounded at 4 MiB (parsing one costs up to about 128 times its size,
  measured), a reply of `null` is an error rather than `ok` with no data, and a plugin's stderr
  reaches the host's through a pipe, so on Unix a grandchild left holding it no longer holds a
  caller that captures the host's output (still open on Windows, where a child inherits the host's
  handles). `PluginSession`, which had no caller and no deadline, is removed.
- **An unreadable plugin registry read as "no plugins".** A `.n0x/plugins.json` that cannot be
  read or parsed (a parse error, no permission, an empty file, a dangling link, or a FIFO, which
  blocked every registry read) is now an error with its cause: `capability list` carries it under
  `diagnostics`, `capability run plugin.<x>` and MCP `plugin_run` answer
  `plugin-registry-unreadable` (they said `unknown-capability` and `plugin-not-found`), and
  `plugin list`, `add` and `rm` fail with the cause. The registry is saved atomically.
- **A32 `ldr pc, …` was a plain write to a register named `pc`,** and `ldr r0, [r0, #4]!`
  wrote `r0` twice; both stay `asm` now. `ldmib` read as `ldmia`, the sub form of `adr` as the
  add form, and Thumb's 16-bit `stmia` as increment-before; each now comes from the encoding.
- **arm64 `svc` left `x0` untouched,** where the kernel returns; and memory-tagging stores with
  write-back (`stg`, `stzg`, `st2g`, `stz2g`, `stgp`) moved the base by 1 (or 4) instead of the
  16-byte granule, on all 14 encodings checked against llvm-mc.
- **A saved variable name could land on another variable after the stack-slot rename.** Names
  and types are stored under a variable's synthesized name, and `local_8` used to mean either
  `+8` or `-8`. The store now records which naming its keys were written under
  (`"var_key_version": 2`); a key from the earlier naming is kept apart and placed only where it
  can mean one slot. In a function that has both, it is applied to neither and the answer says
  so, naming both and how to re-apply it. A write moves each key that settles to its current
  name and never overwrites an earlier value; an old file nobody writes is never rewritten.
  A build older than this one ignores those earlier keys, and drops them if it then writes.
- **An unreadable annotation store was silent.** Every answer now carries a note when
  `annotations.json` cannot be read, and the decompile still renders; `annotate show` and
  `list` return the error, and no write can overwrite a store that did not load.
- **The test suite wrote to the user's own store.** Three test binaries left cache files in
  `~/.local/share/n0x`. Every test that starts the CLI or the MCP server now gives it its own
  data directory, and a test fails when a new one does not; a full run changes 0 files there.
- **A system-call wrapper tested the call number, not the result.** x64 `syscall` returns in
  `rax` and overwrites `rcx` and `r11`, but the lift said nothing of `rax`, so `cmp rax,
  -0x1000` after it compared the number just loaded. Over x64 libc, reads of that number after
  a `syscall` go from 329 to 0; `kill`, `sigpending`, `renameat`, `umask` and `unlink`, read
  against objdump, now test and return the result.
- **Two stack slots shared one name.** A local was named from the size of its offset, so the
  slots at `+8` and `-8` were both `local_8`, and 322 of 2 323 libc functions declared a name
  twice; now none does. A negative offset is `local_neg_<hex>`, as fields already were, and
  one function names every local, held there by a test.
- **arm64 instructions outside the access table wrote nothing.** `mov x0,#5; mrs x0,
  tpidr_el0; ret` returned 5; `fmov x0, d0`, the status register of `stxr`, the second
  register of `ldxp`/`stxp` and SIMD post-index write-back were lost the same way. Their writes
  now come from the decoder's operands, over-approximated where it cannot tell.
- **A32 `push` and `pop` moved the stack pointer but stored and loaded nothing,** so a value
  pushed and popped did not round-trip and a slot a `push` overwrote could look unchanged.
  They are the stores and loads they are now, Thumb's too; and store-to-load forwarding
  recognises `base - k`, which is how the A32 lift writes every negative offset.
- **An instruction left as `asm` hid what it read and what it did to memory, on every
  architecture.** A definition only it read was dropped as dead, and the parameter behind it
  left the signature: `mov r8, r9; crc32 eax, r8b` on x64 read as `sub(void)`. A store it made
  was not a store, so an earlier value was forwarded across it: `mov [rcx],edx;
  movnti [rcx],r8d; mov eax,[rcx]` returned `rdx`. Such an instruction now states the
  registers it reads (exactly, bounded by the calling convention, or unknown, which keeps every
  definition alive) and its memory effect (unknown is read-and-write), and every pass honours
  both; a bounded or unknown read keeps a definition alive but is never evidence of a
  parameter. Over x64 libc, 76 signatures change: none loses a parameter, 72 gain one or more
  and none exceeds its prototype in the system headers (system-call wrappers such as
  `renameat` go from `(void)` to their four parameters). Trailing call arguments are now
  trimmed by the recovered parameter set itself rather than by a proxy for it, which removes
  phantom arguments at 334 call sites (`perror` called `fileno_unlocked` with six; it is one).
  Fixed in the same fallbacks: x64 invalidated `zmm` where the IR reads `xmm`, so
  `movsd xmm0,[rsi]; aesenc xmm0,xmm1; movsd [rdi],xmm0` read `*rdi = *rsi`; A32 ignored
  post-index write-back, and a conditional call kept as `asm` clobbered only `lr`; arm64
  recorded `ldr d0,[x1]` as writing `x0`.
- **Halfword multiplies read the wrong instruction.** `smulw<y>` decoded as `smlaw<y>` with the
  other half, `smlal<x><y>` with RdLo = RdHi was refused, and `umaal` and the Thumb
  two-destination multiplies kept a stale high register through the `asm` fallback.
- **32-bit ARM (A32) lifted the wrong registers.** Compared word by word with LLVM's
  disassembler: the decoder put a phantom operand, an encoding field the processor ignores,
  into shifted moves, compares and `mvn` with an immediate, and the lift read it.
  `cmp r4, #0; beq` decompiled as `if (r0 == 0)`, `lsl r0, r1, #2` lost its result and
  `mvn r0, #0` read `~r0`. The decoder moves to `yaxpeax-arm` 0.5 and the lift accepts only
  the operand shapes it expects, leaving anything else as `asm`. Moves shifted by a register
  decode, `lsr #32` and `asr #32` lift to their value, `tst` lifts, an unmodelled flag-setter
  no longer lets a branch read an older compare, `asr` and the signed conditions read their
  operands as signed, an invalid opcode is no longer printed as an instruction
  (`invalidmi`), and A32 register parameters are 32-bit.
- **A decoder panic could end a command without its JSON.** The 0.5 decoder panics on
  1 474 560 of the 2^32 A32 words (`ldrd`/`strd` with Rt = 15, invalid per LLVM). The class
  is refused before decoding and no panic crosses the decoder boundary; an ignored test runs
  all 2^32 words.
- **Shifts meant three things.** The emulator, the optimizer's constant folding and the
  value-set analysis each treated a count at or past the operand width differently; the fold
  turned `x >> 256` at 8 bits into `x >> 0`. One definition now serves all three: such a count
  yields 0, or the sign fill for an arithmetic shift, and a test holds the three together.
- **x64 `shlx`/`shrx`/`sarx` did not mask the count** the way the processor does, and `sarx`
  read a 32-bit operand as unsigned.
- **Thumb 16-bit conditional branches pointed 2 bytes past their target** (`beq` at 0x100 to
  0x106 read as 0x108).
- **`guide` and `--help` misstated the 32-bit ARM support** ("decode-only"; `--arch` listed
  only `x64` and `arm64`). They now say what is lifted and what stays `asm`, and a test holds
  the help to what the parser accepts.

## [0.3.4] — 2026-10-07

### Added

- **`project cache [--clear]`**: how much disk the project's caches take, per kind
  (`ir-cache`, `xref-index`, `decomp-cache`, `discover-cache`), and a clear that frees them.
  Only what the engine can rebuild from the image counts as a cache, from one list
  (`ProjectRoot::derived_caches`). A test plants cache files of known size beside the user's
  names; the report and the clear match the planted bytes, and the names survive byte for byte.

- **`strings`**: the text an image holds, each string with its address, section, encoding,
  length and size. UTF-8 and UTF-16LE; in ASCII printable is what binutils `strings` takes it
  to be, with line breaks kept in the string, and past ASCII any character text carries, so
  text in another script is found whole. UTF-16 is read in the Latin, Greek and Cyrillic
  scripts and common symbols only: with every printable character allowed, one library's hash
  tables read as 10 625 UTF-16 strings where binutils found 11. By default the file-backed
  sections that hold no code, or one section, all of them, or a range. `--contains` filters in
  any case; the list is kept for a file, so paging and filtering scan once. Checked on a
  fixture whose strings are planted (each where `nm` puts it, in its encoding); against
  binutils `strings` in both encodings on four system images (15 304 of its strings, none
  missed, none different); and against an independent disassembler's string search on five
  ELF and PE images: 22 822 of its strings (4 486 UTF-16), each inside one of ours, and each of
  our 20 371 ASCII strings exactly one of its. That comparison found the one wide string a
  rule for ASCII read as UTF-16 had thrown away, now kept. Neither checks text past ASCII.

- **`mem span --addr --size`**: every readable stretch of a window, as runs, with the gaps
  between them left as gaps. `mem read` stops where the first stretch ends and refuses an
  address in a gap, so a byte view of a window that crosses a section boundary had to guess.
  Sources say where a stretch can start (sections for an image, pages for a process, regions
  for a snapshot); a failure other than an unmapped address is an error, never a gap. Checked
  on an ELF and a PE fixture against `readelf` and `llvm-readobj` section tables.

- **`decomp pseudo` lists the function's variables** (`data.variables`): each name as
  printed, the key `annotate var` / `annotate vartype` store it under, and whether it is a
  parameter, a stack local or another value. The renderer records each variable where it
  prints it, so a front end renames what the user points at without guessing from the text
  which words are variables. Only parameters and locals take a type.

### Fixed

- **A long-running process answered one file with another file's facts.** What the engine
  keeps between requests (the unwind map, the function list, the reverse-xref index, the
  vtable maps, inferred callee types) was keyed by the source's label, `static:<file name>`,
  which is the same for two files of one name. In one MCP server, `function discover` on a
  file with 10 functions answered 4, with `ok`, after another file of that name had been
  asked about. Sources now have an identity made from their content (`SourceId`; none for a
  live process, about which nothing is kept), and every one of those memos is keyed by it. A
  test asks about two such files in turn in one process and compares each answer with a fresh
  process's.
- **Reads under an ELF's thread-local zero-fill section came back empty.** The linker gives
  `.tbss` the address the following sections also start at, because it takes no room in the
  image, and the ELF source mapped it anyway: as the first match it shadowed `.init_array`,
  `.fini_array`, the start of `.data.rel.ro` (where C++ vtables live), `.dynamic`, `.got` and
  `.data`, and every read there answered `ok` with no bytes. 568 of 9 386 ELF files on one
  system have such a layout. A sweep of every file-backed section of every ELF file there,
  against the bytes at `readelf`'s offsets, found 348 sections read wrongly in the first
  2 000 files before the fix and none of 204 692 sections in all 9 367 files after it. A test on
  a fixture fails when `.tbss` is mapped again.
- **`annotate var` and `annotate vartype` stored names that change nothing.** Any name was
  accepted with `ok:true`, including one that is not a variable of the function, and a type
  on a value the decompiler never types. With the image (`--file`, or the one a `serve`
  session holds, which it now supplies) the name is checked against the decompiler's own
  `variables` in every style. A name that is not a variable is refused (`not-a-variable`,
  listing the ones the function has); a name the page shows is stored under its key; a type
  on a value is refused (`takes-no-type`). Without an image nothing is checked, and
  `meta.note` says so. A test checks each case and fails with the check switched off.
- **An `endbr64` where a call returns was listed as a function.** The code after a `setjmp`
  carries `endbr64`, because `longjmp` comes back to it indirectly, and the scan trusted the
  marker even inside a declared function's extent. A marker inside an extent is now an
  entry only when the instruction before it, decoding from the declared start, is not a
  call that ends on it. On Qt6Gui this removed the one false start among the five with no
  unwind entry; the other four, and every listed start on two more images, are functions
  (CRT helpers, `_init`, targets of direct calls, an assembly routine). A test fails when
  return sites are accepted again.
- **`analyze` missed the functions an image declares.** It ran a discovery of its own without
  them: 4 130 functions on a Rust binary whose unwind table declares 6 730, 116 331 on a C++
  library declaring 123 192. Everything it builds from that list (signature names, propagated
  types, class layouts, the warm-up) skipped the rest. `analyze` and `function discover` now
  take one list from one helper: every executable range, not only `.text`, with the declared
  functions. Checked against the images' own `.eh_frame`: every FDE start is listed on all
  three images. A test fails if the two commands count differently, and it failed before the
  fix (1 569 against 2 069 on its own binary). On a PE the first version of this fix still
  took `.pdata` alone, before the helper: 2 949 against 3 198 on the Windows test binary, where
  the same test caught it, and 6 681 against 8 258 on a cross-built Windows binary. Now the
  helper is the only list on both formats, with `.pdata` and the exports among the functions
  the image declares, and a failed scan is an error instead of zero functions.
- **Re-opening an image scanned its functions again.** The scan of a file is now also kept in
  `.n0x/discover-cache/`, keyed by the analyzer generation and the code bytes. On the same
  library a new session lists everything in 0.5 s instead of 10.9 s. A test changes one byte of
  code in the same file and requires a new key. It fails, as it should, when the bytes are
  left out of the key. The store behind it (`n0xis_project::store`) is one implementation for
  new kinds of cached entry; the three older caches still carry their own copies.
- **Paging `function discover` repeated the whole scan for every page.** Measured on a
  159 MB library: 10.6 s per page of 20 000, whatever the offset, so a front end needed over
  a minute to list 116 000 functions. In a session, the scan of a file or snapshot is now kept
  and paged, with names attached per page. A test lays the pages end to end against one
  unpaged answer and renames a function between two pages; it fails, as it should, when
  later pages stop reading current names. The prologue-scan path also reports `meta.total`
  now. The scan always covered the whole range, so the total was there to report.


- **`process ps` named every Windows program run by Wine `wine-preloader`.** Such a
  program's `/proc/<pid>/exe` is Wine's loader, so the list gave each of them the loader's
  name, and `--filter` with the program's name found none of them. A process whose `exe` is
  one of Wine's or Proton's loaders is now named by the last part of the first word of its
  command line, which Wine leaves as the program's path; every other process keeps the
  binary's full name. A test (`oracle` feature) builds a program whose name is longer than
  the 15 bytes the kernel keeps in `comm`, runs it under Wine 10 and finds it in the list by
  its full name; before the fix it found the program listed as `wine-preloader`.

## [0.3.3] — 2026-10-05

### Fixed

- **`profile --exports` listed forwarded exports as code.** An export whose table
  entry points inside the export directory is a `MODULE.Function` string; it now
  carries `forwarder`, the image reports `forwarded_count`, and the address
  figures count only exports with code here. One export-table reader serves the
  loader and `profile`, so forwarders no longer reach the symbol map or `sig gen`
  (measured against an independent reader on nine PE images: all 591 forwarders
  marked, no other export).
- **In a `serve` session, `find --bytes` searched the wrong file** (the pattern was
  taken for an inline-bytes source) **and `dump save` stored the session's image.**
  A session now decides whether a request names its own source from the
  command's argument ids, and a command that would read stdin inside a session is
  refused instead of hanging it.

### Changed

- `game grep` is now `concept grep`, and `table freeze` is now `table pin`. The old
  spellings still parse to the same commands and still answer with their old
  schema ids, so scripts written against them keep working.
- `serve` reads JSON argument arrays as well as text lines, and its banner lists
  the forms it reads.

### Removed

- The companion-window crate was removed from the workspace.

### A Win64 rule was being applied to System V — and the dispatch metric went *down* for a good reason

- **Which frame slots a `call` clobbers is an ABI question, and it was assumed.**
  Win64 requires the caller to reserve 32 bytes of home/shadow space at
  `[rsp, rsp+0x20)` that the callee may write, so nothing there survives a call.
  System V has no shadow space at all — it has the 128-byte red zone **below**
  `rsp`. The optimizer applied the Win64 window unconditionally, so on every ELF
  target **every local in the low 32 bytes of the frame was discarded at every
  call** — exactly where a compiler spills the first few. The window now follows
  `MemorySource::abi_name()`; PE behaviour is unchanged by construction.
- **Measured on a Qt shared library, 22 415 functions.** Recovered fields
  **2 493 → 2 505**, methods **3 948 → 3 970**, typed fields **98 → 99**,
  parameters carrying a type **22 823 → 23 054**, recovered return types
  **315 → 343**, propagated parameters **105 → 149**. The `sizeof` oracle holds
  at **18 of 21**. The three neutral PE regression gates are byte-identical
  (0.924375 / 0.969625 / 0.920875, same flag sets).
- **Resolved virtual calls fell 126 → 123, and that is the analysis getting more
  honest, not less capable.** All three losses are in `QBasicDrag`, and all three
  come from one field losing a type: `QBasicDrag+0x58` was typed
  `QRasterWindow *`. The real Qt headers say the member is a
  `QShapedPixmapWindow *`, and `QShapedPixmapWindow : public QRasterWindow` — so
  the recovered type was a **base class**, and every dispatch resolved through it
  read a slot out of the *base's* vtable for an object whose dynamic type is the
  derived class. That is right only if the derived class overrides nothing at
  that slot, which nothing here can know. The claim is gone, the calls read as
  indirect again, and rule #1 (a wrong callee is far worse than an unresolved
  one) is satisfied rather than violated.
- **A latent hazard is recorded rather than left implicit.** Devirtualization
  through a field requires only that the field's recovered type be a pointer —
  but a *base-class* type is a perfectly sound type and an unsound vtable. Both
  directions of the error exist in the current layout (`QPixmap+0x10` carries a
  derived claim for a base-typed member). See `ROADMAP.md`.

### A dispatch through a constant vtable — implemented, sound, and zero yield here

- `call [&Class::vtable + k]` needs no class and no type: the instruction names
  the table. It is matched now, unit-tested, and multiple inheritance is no
  obstacle in this one case, because the usual refusal exists to avoid guessing
  *which* table a class name means and here the table is what is given.
- **Its measured yield on this corpus is zero, and the first reading that said
  otherwise was a broken script.** A count of the unresolved calls reported 7 of
  this shape; that script followed the *rendered* `x = y` chain, which has no
  phis in it. The IR does. Every one of those calls is an arm of the compiler's
  own devirtualization guard — `if (slot != &Known::m) { v = *obj; } else
  { v = &Known::vtable; }` — so the dispatch reads a phi joining a loaded vptr
  and a constant, which is refused because the inputs disagree, and refused
  correctly. The call sits *after* the join, so even path-sensitive knowledge of
  each arm would not resolve it. Eighth time in this phase that a ceiling was a
  measurement defect rather than a missing feature.

### What the remaining unresolved dispatches actually need, measured

- The largest bucket dispatches on an object that is a **field of another
  object**. Of those the owner class is known for 90; 10 already have the field
  typed, and the other 80 need **11 distinct `(class, offset)` pairs** — **51 of
  them one single field**, `QVulkanWindowPrivate+0x290`. It is not 285
  independent problems.
- That field is filled by the return value of one named call, whose return type
  is unknown because its two return paths disagree: one returns a freshly
  constructed object (which the constructor seed names), the other returns the
  cached pointer read back from the cell the first path stored it into. Joining
  them is store-to-load reasoning through a memory cell across a call — i.e.
  **points-to / alias precision**, Phase 10's one untouched core item. The rank
  that item has always carried is now measured rather than asserted.

### `__CxxFrameHandler4`: corpus found, format confirmed, parser deliberately not written

- **The corpus exists after all.** Every x64 PE on this machine was scanned by
  resolving each `UNWIND_INFO`'s handler RVA through its `jmp [IAT]` thunk to an
  import name — the precise test rather than a heuristic. Three binaries use
  `__CxxFrameHandler4`: two are a Windows build of the **ICU** Unicode library
  (neutral and universally known, the same category as the Qt shared library used
  elsewhere here), at **1 080** and **355** functions, plus a vendor graphics DLL
  at 14. **1 449 functions over 978 distinct `FuncInfo4` payloads.** The previous
  entry's claim that no neutral target on hand contains FH4 is superseded.
- **The format is confirmed, by two independent descriptions and by the bytes.**
  Microsoft's `ehdata4_export.h` and a third-party reverse-engineering write-up
  agree on the header byte (`isCatch` 0, `isSeparated` 1, `BBT` 2, `UnwindMap` 3,
  `TryBlockMap` 4, `EHs` 5, `NoExcept` 6) and on which fields are omitted when
  their bit is clear, `dispIPtoStateMap` being the one always present. The corpus
  agrees on its own: a `0x28` payload carries exactly two RVAs and a `0x60`
  payload exactly one, and the first unwind entry of a `0x28` payload decodes to
  type `DtorWithPtrToObj` with action RVA `0x11e0` — the bytes immediately after
  the function that owns it, its destructor funclet — and frame offset `0x30`.
- **No parser, and the format is not the reason.** Across all 978 distinct
  payloads the header takes three values — `0x28`, `0x60`, `0x68` — and the only
  bits ever set are `UnwindMap` (890), `EHs` (978) and `NoExcept` (110).
  **`TryBlockMap` is set in none of them.** Every FH4 payload in the available
  corpus is cleanup-only: destructor unwind and `noexcept`, with not one
  `try`/`catch` block. A reader would recover zero regions and could be checked
  against neither falsifiable property this work uses — a range inside its own
  function, and a landing pad that is itself a `RUNTIME_FUNCTION` start. The
  blocker moved from "no corpus" to "a corpus with none of the construct".

### The lift tail is closed — 45 `// asm:` nodes left, each for a stated reason

- **Integer division.** `div`/`idiv` read as two intrinsics over the real
  128-bit dividend (`__udiv`/`__urem`, `__idiv`/`__irem` over `rdx`, `rax`,
  `src`). The quotient is parked in a temporary and moved in last: both halves
  read the *pre*-division `rdx:rax`, so writing either register first would feed
  the other its own result. Division by zero traps on the hardware and nothing is
  invented to model it; the flags stay opaque, as the manual leaves them.
  Only the 32/64-bit forms — the narrow ones write `ax`/`ah` sub-registers this
  model would have to guess at.
- **Bit tests, exactly.** `bt` writes **only** flags, so the lift is that write
  alone rather than a preserved instruction that invalidates registers it never
  touches. `bts`/`btr`/`btc` with a *register* index are exact — the hardware
  masks the index to the operand width — while the memory-destination form stays
  opaque, because there the index also displaces the address.
- **`movbe`** is a move through `__bswap`; **`rorx`** is two shifts and an or
  with no flag write; **BMI1 `andn`** is `~a & b`.
- **A `CL`-count rotate is no longer an unknown instruction.** It cannot be
  written as two shifts without modelling x86's count masking, but it is a named
  operation on two values — so it reads as `__rol(x, n)` and keeps its dataflow
  instead of going through the opaque path.
- **Half-precision conversions, packed absolute value, lane insert and partial
  moves, variable blends, rounding, the FMA family and the predicate-carrying
  compares** each lower to one named intrinsic. FMA accumulates into its
  destination, so it keeps operand 0 as an input — which the non-destructive VEX
  rule deliberately does not assume. FMA and `vcmp*` are matched by mnemonic
  name: 48 spellings of one operation say nothing a list of them would add.
- **Measured over a 1 539-method sample of a Qt shared library:** `// asm:`
  nodes **304 → 45**, functions carrying any at all **107 → 31**. As a side
  effect of code that now lifts end to end: classes **383 → 384**, fields
  **2 485 → 2 493**, methods **3 943 → 3 948**, parameters carrying a type
  **22 760 → 22 823**. Typed fields (98), resolved virtual calls (126),
  unresolved indirect calls (670) and the `sizeof` oracle (18 of 21) are all
  unchanged.
- **What is left, and why it is left.** 18 genuinely undecodable bytes; 10
  `lock`-prefixed instructions and 8 `xchg`, whose *values* are expressible but
  whose whole meaning is atomicity — rendering them as ordinary arithmetic would
  mislead a reader of a lock; 5 `rep` string ops, whose implicit loop this IR has
  no shape for; and 4 `vpmaskmovd`, a conditional memory access per lane, which
  is the refusal masked EVEX already gets.

### Field types from the value class closure — and a return-type rule the oracle killed

- **One definition of "what class does this value hold", read by two passes.**
  The class-layout pass typed a stored value by following plain copies back to a
  parameter or a call; `devirt::class_closure` already carried a class along
  strictly more edges. It is now the layout pass's fourth field-typing source,
  reused rather than restated — an agreeing phi, a stack spill and reload, a
  typed field load, a direct call's return type, and a known vtable written into
  an object all reach field typing now. Built lazily, only for a method that has
  a store the three older sources could not answer.
- **A new class seed both passes get: the constructor.** A variable handed to a
  constructor of `C` as argument 0 **is** a `C *` — the ABI settles that, and it
  is the one seed that reaches a *freshly allocated* object, which is how a
  d-pointer is born (`d = operator new(…); C::C(d, …); this->d_ptr = d`).
  Construction order settles the base-vs-derived ambiguity: a derived
  constructor runs its base's first, so the later call wins, and a stored vtable
  overrides both.
- **Measured as a clean A/B on a Qt shared library, 22 415 functions.** Typed
  fields **90 → 98**, every new one a d-pointer with 2–41 contributing methods
  (`QRasterPaintEngine+0x18 = QPaintEngineExPrivate *`, `QPainterPathStroker+0 =
  QStroker *`, …); no field lost a type and none changed. Classes **383**,
  methods **3 943**, fields **2 485** and typed parameters **22 756 → 22 760** —
  none worse. Over a 1 539-method sample, resolved virtual calls **125 → 126**
  and unresolved indirect calls **671 → 670** — a single call, because six of the
  eight new types are `…Private *` pointers to classes that have no vtable to
  dispatch through. The `sizeof` oracle against the real Qt headers holds at
  **18 of 21** with the same three over-reports at the same offsets, and the
  layout phase's wall clock is unchanged.
- **A return-type rule was built, measured wrong, and removed.** `return this->f`
  with `f` typed, and `return v` with the closure naming `v`'s class, recovered
  **118** return types — and the Qt headers falsified **55** of them outright:
  they are on functions that return `void` or a struct **by value**.
  `QWindow::opacity` returns a `qreal` in `xmm0` and merely leaves `d` in `rax`;
  `QPixmap::rect` returns a `QRect` in `rax:rdx` and its early-out is a zero.
  **Nothing inside a function distinguishes a returned pointer from a scratch
  value the ABI leaves in the return register.** Gating the claim on the only
  local proof — some caller dereferencing the result — admitted **0 of 118**,
  because the accessors this rule can read are `inline` in the headers and their
  out-of-line copies are weak symbols nothing calls. Wrong where it fires, unused
  where it is right; both halves are removed and the finding is recorded in
  `ROADMAP.md` instead of the code.
- **Two counters added to `analyze --layout`**: `layout_claims_by_value_closure`
  and `layout_fields_by_fixpoint`, so each source's yield is readable rather than
  assumed. On this target: **15** and **0**.

### MSVC C++ `try`/`catch` edges — and a correction to the previous entry

- **The handler data was being read in place when it is an RVA.** For MSVC C++
  exception handling on x64, `UNWIND_INFO`'s handler-specific dword is not data:
  it is a **pointer to a `FuncInfo`**. The previous entry read it inline, found
  no magic, and concluded the classic format was absent from these binaries.
  Dereferenced, it is there in the hundreds: **659** in one neutral C++ runtime
  DLL, **127** in another. That claim is corrected here rather than left
  standing.
- **`FuncInfo` (magic `0x19930520`–`0x19930522`) is parsed.** Unlike the SEH
  scope table this format identifies itself, so nothing rests on guessing which
  handler the data belongs to. Its shape is indirect: a `TryBlockMapEntry`
  carries a **state range**, not addresses, and the bytes those states cover live
  in a separate IP-to-state map — so the protected range is reconstructed by
  walking that map in address order, keeping the runs inside the block, and
  pairing each with every `catch` entry the block declares.
- **A `catch` is a funclet, and that had to be handled or the result was wrong.**
  MSVC compiles each `catch` into a separate function with its own `.pdata`
  entry, and every one of them points back at the *parent's* `FuncInfo` — so the
  parent's try ranges were reported again under each funclet, where they do not
  lie. Caught by the containment property, not by reading: **199 of 360** ranges
  on one DLL were outside the entry that named them. A range is now attributed to
  the function whose bytes it covers.
- **Verified three ways on neutral, universally-known binaries.** Function counts
  match `llvm-readobj --unwind` exactly (1 398 / 2 512 / 1 930); every recovered
  range lies inside its own function (161/161, 224/224, 162/162); and — the check
  that could have failed and did not — **158 of 161, 204 of 224 and 150 of 162
  recovered landing pads are themselves the start of a `RUNTIME_FUNCTION`**,
  which is exactly what an MSVC catch funclet is, cross-checked against
  `llvm-readobj`'s own function list. Regions on one runtime DLL: **186 → 224**.
- **`__CxxFrameHandler4` is stated as blocked, with the evidence.** On a large
  modern C++ PE, **88 555** handler-data RVAs point at a payload with **no
  magic** whose header byte is `0x28` in 81 572 cases — the compressed
  `FuncInfo`, which is undocumented and MSVC-version-dependent. It is refused
  rather than guessed at, and no neutral target on hand contains it, so it cannot
  be verified here even if it were parsed.

### Packed and scalar vector arithmetic is lifted (Phase 10, item 4 finished)

- **The VEX/EVEX half of the whole vector layer.** Bitwise ops (`vpxor`,
  `vpand`, `vpandn`, `vorps`, …) lower to exact bit-operations; arithmetic,
  compares, shuffles, permutes, blends, packs, shifts, lane-widening,
  insert/extract, conversions and square roots to one named intrinsic each. A
  scalar FP compare (`vucomisd`) and `ptest` write only flags, and the flags stay
  opaque — the relation is a float one this integer IR cannot state, so nothing
  is claimed beyond "the flags were written".
- **One path serves both encodings, and the difference is load-bearing.** Legacy
  SSE is read-modify-write (`addsd xmm0, xmm1` means `xmm0 = xmm0 + xmm1`), VEX
  is non-destructive (`vaddsd xmm0, xmm1, xmm2` means `xmm0 = xmm1 + xmm2`).
  Counting operand 0 as a source in the VEX form would invent a dependency on
  whatever the destination held before, so `EncodingKind` decides — not the
  operand count, which `pinsrq` (legacy, three operands) would get wrong.
- **`leave` is lifted exactly**, and the order is the trap: after `rsp = rbp`,
  the pop and the adjust both read `rsp`, because reading `rbp` would read the
  value just popped into it.
- **Masked EVEX forms stay opaque throughout.** With a `{k}` operand the
  operation is conditional per element; an unconditional lift would state which
  lanes changed when the mask decides that at run time.
- **Measured over 1 460 methods of a Qt shared library:** `// asm:` nodes
  **6 655 → 373**, and the functions carrying any at all **646 → 113** — 92% of
  the sample now lifts end to end, against 56% before this and 0% before the
  data-move work. Recovered class fields **2 468 → 2 485**, classes 382 → 383,
  methods 3 933 → 3 943; parameters carrying a type at all **22 103 → 22 756**.
  The `sizeof` oracle holds at 18 of 21, resolved virtual calls at 90.
- **What is left is a short, mixed tail**, reported rather than rounded away:
  `idiv` (56 — integer division, a different class of change), `movbe` (40),
  `vcvtph2ps`/`vcvtps2ph` (51, half-float), `vpabsb` (29), `bt` (26), and 18
  genuinely undecodable bytes that must stay `(bad)`.

### A class now travels to where the dispatch reads it (Phase 10)

- **`devirt` binds a class to variables, not to one SSA name.** The map was keyed
  on the *entry* name (`rdi.0`) and carried nowhere else, so a dispatch on any
  later version of that register — or on a value the function had just loaded —
  found nothing. A class now moves along every edge that carries a value: a copy
  (through casts), a phi whose incoming values agree, a stack spill and reload,
  a **field load** whose type the program-wide layout proved (pointer types only
  — an embedded sub-object's first word is its own vptr), and a **direct call's
  return value** whose type whole-program propagation proved.
- **A known vtable written into an object settles that object's class.** The
  constructor idiom, generalized off the parameter list: it is the one piece of
  evidence that needs no other type to exist first, and Qt code builds `QPixmap`s
  and `QImage`s as stack locals constantly.
- **Measured: resolved virtual calls 88 → 90**, in 70 → 71 functions, over 1 460
  methods of a Qt shared library. Class layouts are unchanged in every respect
  (382 classes, 3 933 methods, 2 468 fields, 90 typed, 106 propagated
  parameters) and the `sizeof` oracle holds at 18 of 21.
- **That is far less than the shape of the problem predicted, and the reason is
  worth more than the change.** Of 265 unresolved dispatches, 125 needed a typed
  field, 29 a callee's return type, 22 only a copy — 176 that the closure now
  covers *mechanically*. It moved 2. The facts are not there to move: **90 of
  2 468** recovered fields carry a type (3.6%), and **315 of 22 413** functions
  have a recovered return type (1.4%), those 315 being almost entirely
  by-value-return buffers. The ceiling is seed density, not propagation — the
  same finding priority 3b recorded for parameters, now measured for fields and
  returns.
- **A second hypothesis, tried and reverted.** Devirtualizing *inside* the layout
  pass, so a resolved `this->d->method()` would name a class and feed the
  field-typing rule that needs one: typed fields **90 → 90**, and a third more
  wall-clock. The circularity is real; breaking it there buys nothing, because
  the dispatches that resolve are not the ones whose result is handed on as a
  `this`.
- **The measurement itself was wrong and is corrected.** The dispatch counter
  matched only the `(*x->field_0xNN)(…)` spelling and silently missed
  `(*rax.2)(…)`, undercounting by 2.5×. The honest figure over the same sample is
  **659 → 657** unresolved indirect calls, not 265.

### PE exception edges — `.pdata` + `.xdata` scope tables (Phase 10, priority 0)

- **`function eh` now answers on a PE.** The ELF half (`.eh_frame` +
  `.gcc_except_table`) shipped earlier; this is its Windows sibling,
  `scan_pdata`, behind the same command and the same artifact shape.
- **Every `RUNTIME_FUNCTION` gives an authoritative `[begin, end)`** — the same
  ground truth ELF `st_size` and a DWARF FDE's `pc_range` give, and the
  end-of-function heuristic does not. That is worth having on an image with no
  `__try` in it at all.
- **The handler data is accepted on evidence, not on a name.** Nothing in the
  format says which handler an `UNWIND_INFO`'s private data belongs to — the
  handler field is an RVA into a statically-linked CRT with no symbol on it. So
  the bytes are *parsed as* a `__C_specific_handler` `SCOPE_TABLE` and accepted
  only if **every** entry validates: a sane count, `begin < end`, and each
  address either zero, the reserved `1`, or inside an executable section. One
  bad entry rejects the whole table. SEH semantics pick the edge: a
  `__try`/`__except` jumps to `JumpTarget`, a `__finally`'s routine *is*
  `HandlerAddress`.
- **Verified against an independent tool and a falsifiable property.** Function
  counts match `llvm-readobj --unwind` **exactly** (467 and 371 250 on the PE
  regression targets), and every recovered protected range lies strictly inside
  its own function's `[begin, end)` — 52 of 52 and 136 of 136, none outside.
  Re-verified on neutral, universally-known binaries: Microsoft's own
  `msvcr120_clr0400.dll` (2 512 functions, **186** regions) and
  `ucrtbase_clr0400.dll` (1 930, **162**), both matching `llvm-readobj` exactly
  and both fully contained.
- **The cost, measured and not hidden.** Over the 41 functions of the smaller
  target that carry a protected range: gotos **54 → 155**, pseudo lines
  **2 073 → 2 709**, `// asm:` nodes unchanged at 15. That is not worse lifting —
  it is +636 lines of code that used to be dropped: an `__except` block has no
  incoming branch, so the structurer discarded it and its instructions never
  rendered at all. The standing PE quality gate is unchanged (0.925000 /
  0.915875, identical flag counts).
- **Not covered, and it is the larger half of a modern C++ image.** MSVC's
  `__CxxFrameHandler4` stores a compressed, undocumented blob rather than the
  classic `FuncInfo`; on the 371 250-function target **89 790** handler payloads
  are that format and are refused rather than guessed at. The classic `FuncInfo`
  (magic `0x19930520`–`0x19930522`) is recognized so it can never be misread as a
  scope count — its try-block map is a follow-on. Neither target in this corpus
  contains one, so nothing about that path is claimed as verified.

### The hidden return slot survives a stack spill (Phase 10)

- **A large-object getter parks its result buffer on the stack.** The x64 ABI
  marker for a by-value return — the function hands the caller's buffer back in
  `rax` — was matched through copies and phis, but not through **memory**.
  `QFontIconEngine::scaledPixmap` spills the buffer for the length of the
  function and returns the reload, so nothing in the copy graph connects the
  returned value to the argument register, and the function looked like an
  ordinary method whose `this` was the buffer. The marker now tracks the *slot*
  the buffer was stored into, and the reload out of it counts.
- **Measured, same binary and build, over 1 460 methods:** resolved virtual
  calls **83 → 88**; the `sizeof` oracle over 21 public Qt classes **17 → 18**
  inside the true object size — `QMovie` was one of these getters. Typed class
  fields **89 → 90**, propagated parameters **105 → 106**.
- **Two correct refusals confirmed while measuring, not worked around.** A
  dispatch like `(*this->d->field_0x1a8)(…)` where `QTextDocumentPrivate`'s
  whole vtable is 11 slots is a call through a **function-pointer field of the
  object**, not a virtual call; the vtable-bound check refuses it, and that is
  the right answer rather than a gap. The `operator=` family genuinely returns
  `*this`, so the argument shift can mis-fire there — the layout oracle is the
  check that would catch it, and it did not.

### A virtual call's own target was being deleted as dead code (Phase 10)

- **`stmt_read_exprs` never yielded an indirect call's target.** Use-counting
  therefore saw zero uses of the variable a C++ virtual dispatch loads the vptr
  into — its only consumer *is* the call target — and dead-code elimination
  deleted the load. What survived was a call through a variable nothing defined,
  which cost three things at once: the argument register it came from dropped out
  of the recovered arity, the class that register identified was lost, and the
  dispatch could not be resolved. Measured on a Qt shared library: **232 of 274**
  unresolved virtual dispatches were exactly this.
- **`this` is argument *one* in a member function that returns by value.** The
  x64 ABI puts the caller's result buffer in the first argument register and
  shifts `this` to the second. That was already detected — and used only to
  *refuse* the function, which threw the class away for everything it did,
  including the virtual calls it makes on `this`. It is now read as what it is: a
  shift. `QFontIconEngine::pixmap()` recovers `(QPixmap *ret, QFontIconEngine
  *this, …)` and its dispatch resolves. Every by-value getter — `pixmap()`,
  `toImage()`, `text()` — is this shape.
- **Devirtualization sees through a phi whose inputs agree.** The compiler's own
  devirtualization guard (`if (slot != &known) call *slot; else call known;`)
  puts the vptr in a phi, and the definition map was built from assignments only,
  so the walk stopped at the join. A phi is now folded when **every** incoming
  value has a defining expression and they are all structurally equal — a phi
  whose inputs disagree is left alone.
- **Measured, same binary and build, over 1 460 methods:** resolved virtual calls
  **65 → 83**, in **55 → 68** functions; dispatches still rendered
  `(*x->field_0xNN)(…)` **277 → 266**. Class layouts: **373 → 382** classes,
  **3 360 → 3 943** methods, **2 363 → 2 467** fields; whole-program propagated
  parameters **84 → 105**. The `sizeof` oracle over 21 public Qt classes is
  **unchanged at 17 of 21** — the shift's known false positive is `operator=`,
  which genuinely returns `*this`, and the oracle is what would have caught it.

### AVX data movement is lifted, not printed as assembly (Phase 10, item 4)

- **The VEX/EVEX spelling of a move now lifts like the legacy one.** `movups`,
  `movdqa` and friends had been lowered to load/store/copy for a while; their
  `v`-prefixed forms had not, so on any binary a modern compiler emits they came
  out as `// asm:` nodes — holes the SSA cannot see through. Added `vmovdqa`,
  `vmovdqu` (and the AVX-512 `32`/`64`/`8`/`16` element-size spellings),
  `vmovaps`, `vmovapd`, `vmovups`, `vmovupd`, the non-temporal `movntdq` family,
  and the cross-domain scalars `vmovq`/`vmovd`/`vmovsd`/`vmovss`. Width comes
  from the register operand, so a 256-bit `vmovdqa ymm0, [rax]` is a 256-bit
  load rather than a guess.
- **`endbr64` and `vzeroupper` lower to nothing.** The first is a CET landing
  pad — architecturally a `nop`. The second clears the lanes above 128 bits,
  which this model does not represent at all (a vector register is one SSA name,
  no lanes), so there is nothing here for it to clear.
- **A masked EVEX move is deliberately refused.** With a `{k}` operand the move
  is conditional per element; lifting it as an unconditional one would state
  which bytes changed when the mask decides that at run time.
- **Measured over 1 460 methods of a Qt shared library:** `// asm:` nodes
  **14 268 → 6 655**, and the functions carrying any at all **1 460 → 646** — 814
  of them are now lifted end to end. Recovered class fields **2 084 → 2 363**: a
  16-byte `vmovdqu [rdi], xmm0` is a field write, and every one of them used to
  be invisible. Parameters carrying a type at all **21 193 → 22 103**.
- **`typeflow_propagated_params` reads 100 → 84, and that is the metric being a
  delta, not a regression.** It is `now_typed − locally_typed`: 910 more
  parameters are typed *locally* than before, so fewer of them need propagation
  to fill in. The absolute count is reported above for exactly this reason.
- **What it did not buy, stated rather than omitted.** The unlifted AVX was the
  leading suspect for the virtual dispatches that stay unresolved even where the
  class and its vtable are both known. It was not the cause: over the same 1 460
  methods, unresolved dispatches through a field are **277 before and 277
  after**. The class layout oracle is likewise unchanged at 17 of 21 Qt classes
  inside the true object size — with one honest movement, `QTextDocument`'s
  extent growing `0x18` → `0x20` because the by-value return buffer it already
  mis-attributed at `+0x10` is now seen at its real 16-byte width.

### The `this` seed reads the symbol table Linux actually has (Phase 10 / 3b)

- **`own_this_class` demangles.** The seed that types a method's `this` read the
  **raw** symbol, and the only mangling it understood was MSVC's. An ELF symbol
  table hands out `_ZNK7QPixmap6isNullEv`, in which no `Class::method` test
  matches anything, so on Linux the seed fired only on the names N0xis's own
  vtable walk had synthesized — **69** of them on `libQt6Gui.so.6`, against
  **9 782** mangled method symbols sitting unread in the same table. It now runs
  the same demangle the layout pass already did, and shares one implementation
  with it, so the class a signature claims and the class a layout files fields
  under cannot disagree. Whole-program **propagated parameters 13 → 100**;
  layout **2 682 → 3 331 methods**, **353 → 369 classes**, **2 036 → 2 084
  fields**, **85 → 88 typed**.
- **A const-qualified Itanium symbol proves non-staticness.** A static member
  function has no `this` to qualify, so `_ZNK…` (or `_ZNV…`) *cannot* be a
  static — the first positive evidence of member-ness that exists on ELF, where
  nothing else in a symbol distinguishes `QPixmap::isNull() const` from a free
  function. It is what lets a class with no vtable of its own contribute
  ordinary methods, not just constructors. The converse is not claimed: a plain
  `_ZN…` may be either, and stays refused unless RTTI recovered a vtable for the
  class.
- **The hidden return slot is caught where it actually occurs.** The `sret`
  refusal matched the returned value by SSA identity, which real code defeats
  two different ways: `QScreen::manufacturer() const` spills the `QString`
  buffer across a virtual call and reloads it, and `QAction::toolTip() const`
  hands it back through a **phi** of `this` and a stack reload. Both filed
  `QString`'s `+0x10` under a 16-byte class. The refusal now matches on the
  first-argument **register** and follows phis, and it moved into `typeinfer`
  too — the signature was typing that buffer `QTextDocument *`. Against `sizeof`
  from the real Qt headers, over 21 public classes: **14 → 17 layouts inside the
  true object size**; every one of the 4 remaining over-reports is a single
  field contributed by a single method (`methods: 1`, against 9–70 for the real
  fields).
- **The over-reports were not what the previous pass said they were.** They were
  attributed to static member functions; the measurement says otherwise — each
  one is a by-value return whose buffer reached `rax` by a route the marker did
  not follow. Two of the three fixed here were found that way, not by argument.
- **Devirtualization through a field, re-measured.** A/B over 1 460 `libQt6Gui`
  methods, the same binary and build, only `.n0x/class-layout.json` present or
  absent, counting dispatches still rendered `(*x->field_0xNN)(…)`:
  **283 → 277**. On the previous build the same A/B moved **310 → 310**.

### A class has one field layout, not one per method (Phase 10, 3b's last ⬜)

- **`function layout` / `analyze --layout`.** Field recovery was per function and
  named after the register a pointer arrived in (`struct_rdi_0`), so a class was
  described by as many disjoint half-layouts as it had methods and nothing it
  learned survived leaving the function. Keyed on the **class** instead, every
  method's observations merge into one field set, persisted to
  `.n0x/class-layout.json`. On `libQt6Gui.so.6`: 22 413 functions → **2 682
  methods, 353 classes, 2 036 fields**.
- **Fields get types, from three kinds of evidence.** An embedded sub-object
  (`&this->f` handed to a constructor), a pointer field (`this->f` handed to a
  member function as its `this`), and a class-typed value stored in. Verified
  against `sizeof` compiled from the real Qt headers: of 21 public classes,
  **19 layouts came out inside the true object size**; `QImage+0x10` is a
  `QImageData *` (agreed by 104 methods), `QWindow+0x8` a `QWindowPrivate *`,
  `QFontIconEngine+0x30` an embedded `QPixmap` — all exactly as the headers say.
- **A dispatch through a field resolves.** `this->impl->method()` — the shape
  that survived the first devirtualization pass unresolved, because the class of
  `impl` is stated nowhere in the calling function — now devirtualizes, using a
  pointer field's type from the layout. A/B over 1 156 `libQt6Gui` methods, same
  binary and build, only `.n0x/class-layout.json` present or absent: **0 → 4
  resolved virtual calls**. `QAction::~QAction` dispatches slot `0x20` of its
  `QActionPrivate *` d-pointer, and two lines earlier the compiler's *own*
  devirtualization guard loads the very address we resolve to — the code under
  analysis independently states the answer. An *embedded* sub-object is
  deliberately refused there: its first word is its own vptr, so treating
  `Widget` and `Widget *` alike would resolve a slot of the wrong table with
  full confidence.
- **`analyze` no longer analyzes with a stale context.** It built one `Ctx` up
  front and kept using it, so the whole-program phases read the binary as if the
  RTTI and signature phases — which had just written names into `.n0x/` — had not
  run. Rebuilding it after those phases: layout methods **960 → 2 682**,
  propagated parameters **3 → 13**, on the same target.
- **The class comes from the function's own symbol and never from its first
  parameter's type.** A derived class's method has a `this` that legitimately
  *is* a base-class pointer, so reading the parameter files every derived field
  under the base: it put a `QImage` at `+0x30` of a `QPlatformPixmap` the header
  says is `0x28` bytes, and inflated the `0x20`-byte `QRhiResource` to an extent
  of `0x1e20` across 145 "methods". Keyed on the symbol: `0x30` across 7.
- **The x64 hidden return slot is refused.** A function returning a large object
  by value receives the caller's result buffer in the first argument register,
  not `this`, and no Itanium symbol says so — `QTextDocument::toPlainText() const`
  filed `QString`'s fields under `QTextDocument`. The ABI requires such a
  function to hand that buffer back in `rax`, so returning your own first
  argument is now a refusal.

### Virtual calls resolve to a method (Phase 10's last ❌)

- **Devirtualization.** `(*rax.1->field_0x8)(rcx, …)` now renders
  `webrtc__rtcp__Tmmbn__vf1(rcx, …)` on a real binary: the object's class × that
  class's RTTI vtable × the slot, read out of the image and rewritten to a direct
  call, and reported in the artifact as `data.devirtualized`. Runs on the **raw**
  SSA — expression propagation destroys the recognizable dispatch shape — and
  re-optimizes afterwards so every style shows it.
- **`this` is now typed in ordinary methods, not only constructors.** A function
  whose own recovered name is `Class::…`, where `Class` is one RTTI found a vtable
  for, gets parameter 0 typed `Class *`. This was the missing seed: without it,
  **0 of 199** sampled methods of the Qt desktop PE had a class-typed parameter, so
  devirtualization had nothing to look a vtable up by. With it, 86 of 199 — and
  portable typed parameters across 8 000 functions went 457 → 1 365, doing more
  for type propagation than propagation itself.
- **Two wrong answers found by reading the output.** A slot past a class's last
  method silently read the **next class's vtable** (now bounded by the next known
  vtable's start), and identical-code folding meant one implementation carried
  another class's name (a dispatch is now named by the class it goes *through*,
  with the folded symbol kept as `implementation`).

### Interprocedural analysis (Phase 10 priority 3)

- **Function summaries** (`function summary`) — the substrate the whole-program
  passes read instead of re-analyzing a callee once per question: does it return,
  what types are its parameters and result, which volatile registers it clobbers
  (and whether that set is complete), whom it calls, and what about it is unknown.
  Using the noreturn fixpoint's own predicate for `returns` — rather than a second
  implementation of it — immediately produced the **real-corpus proof that
  whole-program noreturn propagation fires**, which had been open since August:
  on `libQt6Core.so.6`, `qt_assert` and `qt_assert_x` are flagged only because
  `QMessageLogger::fatal` was proven first, and all three are `Q_NORETURN` in Qt's
  own headers.
- **Whole-program type propagation** (`function typeflow`, persisted by
  `analyze --typeflow`) — a class recovered in one function now reaches the
  functions that touch the same object, along the call graph, to a fixpoint. Only
  *portable* type names travel: a recovered struct's name is per-function
  (`struct_rdi_0`), and letting it cross would make two unrelated callers compare
  **equal** and merge two different objects. A locally proven type is never
  overwritten by a caller's claim; two propagated claims that disagree leave the
  slot unknown. Verified end to end: with the store, `sub_140016054` in
  `Updater.exe` renders `DWORD r9` where without it the same function renders
  `uint64_t r9`. The yield is currently bounded by how many parameters carry a
  portable type at all (457 across 8 000 functions of the Qt desktop PE), so the next lever is
  richer type seeds rather than more propagation.


### CFG fidelity: exact function extents and exception edges (Phase 10 priority 0)

- **ELF function extents are facts now, not heuristics.** `Elf64_Sym.st_size` is the
  linker's own answer and the analysis was re-deriving it. New
  `SymbolProvider::symbol_size` (PE keeps the `None` default) makes `CfgPass` cut exactly
  there and `DiscoverPass` report it. Measured on `libQt6Core.so.6` against `st_size` as
  the oracle: exact boundaries **87.7% → 100.0%**, over-extended **9 → 0**, short **29 → 0**.
- **Exception edges** — priority 0's last missing piece, closed for ELF. A landing pad has
  no incoming branch (the unwinder enters it), so it was an unreachable island. `function eh`
  recovers `(try range → landing pad)` from `.eh_frame` FDEs and `.gcc_except_table` LSDAs;
  the CFG makes each pad a block leader and gives every block overlapping a protected range
  an `eh` successor; the renderer labels it. FDE count verified **identical to
  `readelf --debug-dump=frames`** (14 355), with 8 394 protected regions and 3 093 functions
  carrying pads. Unmodeled pointer encodings yield no region rather than a wrong address.
  PE `.xdata` scope tables are the sibling follow-on.


### Signature naming reaches the whole product (Phase 10 item 8)

- **`analyze --flirt <db.npat>…` persists its matches** into `.n0x/flirt-symbols.json`, so
  the function list, `xref`, the decompiler and the GUI all render library names with **no
  flag of their own**. Until now `--flirt` existed only on `decomp pseudo`, one function at
  a time, so the matcher looked like a decompiler option instead of the triage tool it is.
  The stakes, measured: a *five-line* C program linked statically and stripped discovers
  **1 436 functions, exactly one of which is the author's**.
- **Corpora chain.** `--flirt` is repeatable and merges; two corpora that disagree about
  the same bytes leave the function anonymous rather than guessing. `--flirt` also reached
  `function discover` and `ir manifest` for one-shot use without a project.
- **`sig gen` self-validates the corpus it emits** — it builds the database it would ship,
  replays the matcher against every function of the reference, and drops any signature that
  would name a different one. This closed a real false-name bug found by a ground-truth exit
  test: glibc's `__chk_fail` and `__stack_chk_fail` differ only in wildcarded displacements,
  and an alias on the glue list removed one side, so every `__stack_chk_fail` in every
  target was named `__chk_fail`. Cost of the fix on glibc: 1 signature of 1 070.
- **PLT stubs are no longer signed** (a regression from this release's ELF import work):
  a stub's bytes embed its PLT relocation index, which is specific to one binary's link
  order. The shipped zlib corpus regenerates byte-identical.
- **Verified against ground truth**: signatures learned from one statically-linked
  symbolized program, applied to a *different* stripped one — **639 of 1 438 functions
  named, all 639 correct, 0 wrong**, checked against the linker's own symbol table.


### ELF import resolution — the seam every callee-name analysis reads

- **GOT slots now resolve to import names.** `StaticElf::iat_slot` was a stub
  returning `None`, so on Linux targets every import call decompiled as
  `(**(uint64_t*)(0x6e1a78))(…)` — and, less visibly, the known-API signature
  table, thunk/tail-call recognition and noreturn CFG closure *never fired at
  all*, because each is keyed on a resolved callee name. Built from the dynamic
  relocations (`GLOB_DAT` + `JUMP_SLOT`, x86-64/i386/AArch64/ARM), with the
  provider library taken from `.gnu.version_r` (`getenv@GLIBC_2.2.5` →
  `libc.so.6`) and an honest `extern` when a binary carries none.
- **PLT stubs are named after the import they jump to**, so lazy-bound and
  `-fno-plt` binaries behave the same — the shape that matters on a *stripped*
  executable, where the call is a direct `call` to a stub. Covers `.plt`,
  `.plt.got` and `.plt.sec` (CET `endbr64`) without assuming an entry size.
- **The noreturn table learned the glibc/Itanium names** it needed to be useful
  on ELF: `__stack_chk_fail`, `__assert_fail`, `_Unwind_Resume`, `__cxa_throw`,
  `_ZSt9terminatev`, `pthread_exit`, `exit`, and the `std::__throw_*` family
  matched by mangled shape. `error(3)` is excluded on purpose — it returns when
  `status == 0`.
- **Effect, against ELF `.symtab` sizes as ground truth** (`libQt6Core.so.6`,
  309 functions with a true size): exact function boundaries **76.4% → 87.7%**,
  over-extended functions **62 → 9**, total overshoot **20 356 B → 1 771 B**.
  `_Z9qBadAllocv` had measured 1 139 B against a true 55 B, swallowing ~20
  neighbours. Zero PE regression.

## [0.3.2] — 2026-09-14

Correctness fixes for defects present in 0.3.1; no new features. If you have the
0.3.1 binaries, replace them.

- **A switch whose default case gcc `-O2` split into a `<fn>.cold` partition was
  read as a broken graph.** The cold partition is now folded into its parent, so
  the dispatch is complete. 0.3.1 mishandles hot/cold-split switches.
- **An IL2CPP index no longer names a binary it was not imported for.** A
  `default` index used to auto-attach to every analysis and, on a coincidental
  `.text` hit, overrode the real symbol with a fabricated managed name. It now
  records the identity of the binary it was validated against and attaches only
  to that one — a confident wrong answer removed.
- Test-harness hardening that measures the pipeline rather than a starved
  context (symbols attached; own-binary tests moved to committed fixtures).

## [0.3.1] — 2026-09-11

A clean public re-release. No analysis behaviour changed; the changes are to
what the build gates on and what the repository says about itself.

- **The toolchain- and own-binary-oracle tests moved behind a local `oracle`
  feature.** Tests that need a compiler on the machine, or that read N0xis's own
  freshly compiled binary, are instruments for local verification, not things a
  CI runner can honestly gate on. CI now runs the rustc-only tests; the oracle
  suite is run locally with `--features oracle`.
- **Docs describe binaries by measured shape, not by third-party product name.**
  Commercial product and engine names were removed from the tree and its
  history; a target is now described by what was measured about it and its size.
- **Repository history was reset** for the public release.

## [0.2.1] — 2026-08-31

The decompiler jump: from a Memory-SSA foundation to **readable, source-level
pseudocode with C++ class recovery**, verified rung by rung on
real large-application binaries **and** system libraries (see `ROADMAP.md`). Every
item below was confirmed on a real target under the verify-before-✅ rule —
no ML nondeterminism, sound over complete throughout. 56 commits.

### Alias / points-to (Rung 2)

- **2a — escape analysis.** A stack slot whose address never becomes a value
  cannot be touched by a call, a foreign-base store, or an unknown-address
  store — so store-to-load forwarding now survives calls (the block on
  call-heavy real code). Sound on both ABIs, including the System V red zone
  and the Win64 shadow space. Cross-block forwarding on the compression DLL
  jumped 0 → 28 of 400 functions.
- **2b — global (distinct-constant) disambiguation.** Two different absolute
  addresses provably cannot alias, so a store to global A no longer clobbers a
  value available at global B. Sound at every boundary (a register store still
  clobbers a global; a call still clobbers all globals).
- **2c — heap-allocation disambiguation.** Two distinct heap allocations never
  overlap, so a store through one does not clobber a value available at the
  other. Allocation bases are the results of curated allocator calls (malloc/
  calloc/`operator new`/`HeapAlloc`/OpenSSL `CRYPTO_*alloc`/…; `realloc`/`free`
  excluded). This closes the last of the three points-to gaps listed for Rung 2.

### C++ RTTI / class recovery (Rung 7a)

- **MSVC RTTI vtable → class recovery.** `rtti scan` walks `.rdata`'s
  COL→TypeDescriptor chains, validated by the COL self-reference. On a PE/MSVC C++ application binary
  it recovers **3055** vtables; on a PE/MSVC shipping build, **561**.
- **Into the decompiler.** A vtable constant renders `&Class::vtable`; a
  constructor's `this` types to its class (`std::exception *rcx`, not
  `struct_rcx_0 *rcx`); templated names demangle fully (`std::vector<int>`);
  and the **base-class inheritance graph** is reconstructed from the RTTI
  class-hierarchy descriptor (`std::bad_array_new_length : std::bad_alloc,
  std::exception`; the 561-vtable build's 5-level ICU chains). Verified against known STL
  ground truth.

### Readable variables & types (Rung 3)

- **3b — parameters named in the body** (`rcx.0` → `rcx`).
- **3c — SSA-version coalescing**: a register's phi-web collapses to one named
  variable (the readable-locals win — one name per phi-web instead of one per
  SSA version); guarded by liveness +
  interference so the lost-copy / swap / pre-update hazards are refused.
- **3d — complete SSA destruction** via edge copies (critical edges split), so
  no phi destination renders undefined.
- **3e — a typed-locals declaration block** at the top of the function, C-style.
- **3f — signedness inference from use** (a value compared with `jl`/divided
  with `idiv`/arithmetic-shifted is signed).

### Calling conventions (Rung 4)

- **4b — lift-padding call arguments dropped.**
- **4c/4d — ABI-aware argument recovery and call sites**: System V **and**
  Win64, selected from the source (`sysv` for ELF, `win64` for PE) — an ELF's
  parameters and call sites recover the System V registers, and caller-saved
  `rsi`/`rdi` are correctly invalidated across a System V call.

### Expression & idiom quality (Rung 5)

- **5b — stack-canary recognition** (`__stack_guard(...)`).
- **5c — SSE data-move lift** (`movups`/`movdqu`/`movaps`/`movdqa` → 128-bit
  moves; ~4272 `// asm:` lines removed).
- **5d — `setcc` condition reconstruction**; **5e — `cmovcc` → ternary
  select**; **5f — `min`/`max` idiom fold**.
- **5g — immediate rotate lift** (`rol`/`ror` → shift/shift/or, laying hash
  mixes bare); **5h — the intrinsic layer** (bit-scan, SSE mask/compare, scalar
  and packed FP, int↔FP conversions — the `// asm:` census collapses from
  thousands to a handful); **5i — BMI/BMI2 + sign-extend** (`shlx`/`bzhi`/
  `mulx`/`cdqe`/`btr`…, from a PE/MSVC shipping build's newer-ISA finding).

### Readability structuring (Rung 6)

- **6a — `switch` dispatcher + case recovery** (real `switch (rax) { case
  0xK: }`).
- **6b — tail-duplicate shared return regions** (residual gotos ~halved).
- **6c — invert empty-then ifs / drop empty else** (empty-then ifs 398 → 15).
- **6d — `do/while`** when the loop header is an inner branch.
- **6e — negative struct-field offsets read signed** (`field_neg_0x8`, not the
  two's-complement giant hex).
- **6f — else-if chains** (`else { if }` → `else if`).
- **6g — `for`-loop recovery** by induction-step hoisting, verified against
  ground-truth compiled C (gcc/clang -O1/-O2).

### Architectures & formats

- **32-bit i386 (PE32)** — correct decode instead of the previous silent
  mis-decode-as-x64 (the worst class of bug here).
- **AArch32 (ARMv7)** — a full A32 + Thumb lift with predication and sound
  Thumb IT-block handling, shift and shifted-index memory; for the 32-bit ARM
  TV-box target.
- **Static ELF loading** as a first-class source alongside PE.

### Verification breadth

- Beyond large applications: a final regression sweep decompiled **1000/1000 functions with
  0 errors** across 9 binaries — a PE/MSVC C++ application binary, the newer-ISA (BMI/BMI2)
  PE/MSVC shipping build, an ELF/GCC program, and the system
  set `ls`/`openssl`/`libcrypto`/`sqlite3`/`git`/`libc` (avg quality
  0.960–0.998). The static pipeline is robust well beyond the large-application corpus.

## [0.1.1] — 2026-08-30

Decompiler analysis-depth: three verified rungs on the path to
source-level pseudocode (see `ROADMAP.md`). Every item was confirmed on
real Win64 binaries, not just unit tests.

### Added / Improved

- **Rung 5a — branch conditions from arithmetic flags.** A `Jcc` after a
  result-keeping op (`dec ecx; jne`, `sub rax,rbx; je`, `and edx,edx; jne`)
  now reconstructs its condition instead of rendering `/*cond(jne)*/`.
  Loop latches get a visible condition again — on the compression DLL,
  69 of 75 loop headers now carry a real condition (e.g.
  `while ((*(uint8_t*)(rdx.0 + rbx.3) != 0x0))`). Sound-conservative: only
  `je`/`jne` are recovered (sign/magnitude branches depend on carry/overflow
  the result alone doesn't carry and stay opaque), and 8/16-bit or memory
  destinations stay opaque.
- **Rung 4a — precise register-argument arity (Win64).** A register counts
  as a parameter only when used outside a bare pass-through call argument, so
  the lift's fixed four-register call convention no longer pegs every calling
  function at `(rcx, rdx, r8, r9)`. On the compression DLL the arity-4 rate
  dropped from ~100% to a realistic 0–4 spread. A demangled C++ prototype is
  now used verbatim as the signature instead of being wrapped into a garbled
  `uint32_t <prototype>(uint64_t rcx, …)`.
- **Rung 3a — parameter typing from use.** A parameter's signature type is
  inferred from how it is used: a dereferenced pointer reads `struct_rcx_0 *rcx`
  (the C++ `this`) or `void *`; a known-Win32 argument gets its API type
  (`HANDLE`, `LPCWSTR`, …); otherwise `uint64_t`. 87 of 120 functions on
  the compression DLL recover a pointer/struct parameter type.

### Notes

- Argument-arity recovery is Win64-register-specific; System V (`rdi`/`rsi`/…)
  and whole-program call-site agreement are tracked follow-ons.
- The known-API parameter-type path is unit-tested but not yet confirmed
  firing on a real target (the corpus dereferences its pointer params, so the
  struct rule wins by precedence).

## [0.1.0]

Initial v1 pipeline: static PE/ELF + live-memory analysis, optimizing SSA
decompiler with Memory-SSA (Rung 1), watchpoint→decompiled-statement
provenance, managed-runtime name recovery (IL2CPP / .NET NativeAOT / LuaJIT /
Bitsquid), and journaled patching — one `{ok,data,meta}` contract over CLI and
MCP.
