// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// One of each thing a linker names in the COFF symbol table of an image.
// `build.sh` makes three images of it; `coff_names_are_what_objdump_lists.rs`
// reads them.

// Not declared as imported, so the call goes to the import library's stub,
// which the table lists as a function of its own.
void __stdcall Sleep(unsigned long milliseconds);
// Declared as imported, so the call goes through the slot.
__declspec(dllimport) unsigned long __stdcall GetTickCount(void);

int counter = 3;
static volatile int step = 7;
int zeroed[4];

__attribute__((noinline)) static int inner(int x) { return x * step + 1; }

__attribute__((noinline)) int outer(int x) {
    counter += inner(x);
    return counter;
}

// Two names of one function.
int same_as_outer(int x) __attribute__((alias("outer")));

// Nothing but a call to an import. On i386 the bytes are those of an import
// library's stub.
__attribute__((noinline)) unsigned long ticks(void) { return GetTickCount(); }

__attribute__((noinline)) int __stdcall two_words(int a, int b) { return a * step - b; }

__attribute__((noinline)) int __fastcall in_registers(int a) { return a ^ step; }

// Stored as `_init` on i386, which elsewhere is the name of start-up code.
__attribute__((noinline)) int init(int a) {
    for (int i = 0; i < 4; i++) zeroed[i] = a * step + i;
    return zeroed[a & 3];
}

#ifdef DLL
// On i386 it is exported as `offered@4` and stored as `_offered@4`.
__declspec(dllexport) int __stdcall offered(int x) { return outer(x) + zeroed[1]; }
#endif

int entry(void) {
    Sleep(1);
    zeroed[0] = outer(4) + same_as_outer(5);
    zeroed[1] = two_words(1, 2) + in_registers(3);
    return (int)ticks() + init(zeroed[0]);
}
