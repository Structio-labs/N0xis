#!/bin/sh
# Copyright (c) 2026 Tymofii Kosovskyi
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
# Rebuilds the images of `coff_names_are_what_objdump_lists.rs` and records the
# sections and the symbol table GNU objdump lists in each, and in two images of
# other tests.
# Run from this directory.
set -eu
for cc in x86_64 i686; do
    prefix=
    [ $cc = i686 ] && prefix=_
    $cc-w64-mingw32-gcc -O2 -nostdlib -ffreestanding -fno-ident -Wl,-e,${prefix}entry,--no-insert-timestamp \
        -o names-$cc.exe names.c untyped.S -lkernel32
done
i686-w64-mingw32-gcc -O2 -DDLL -shared -nostdlib -ffreestanding -fno-ident -Wl,-e,0,--no-insert-timestamp \
    -o names-i686.dll names.c untyped.S -lkernel32
for f in names-x86_64.exe names-i686.exe names-i686.dll ../native_pe_b.dll ../literals/win64.exe; do
    LC_ALL=C x86_64-w64-mingw32-objdump -h -t "$f" > "$(basename "$f").objdump.txt"
done
