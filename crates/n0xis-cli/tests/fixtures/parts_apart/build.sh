#!/bin/sh
# Copyright (c) 2026 Tymofii Kosovskyi
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
# Rebuilds the images of `a_part_placed_apart_is_its_functions.rs`: one with its symbol
# table and its twin without. Run from this directory.
set -eu
gcc -O2 -fno-ident -fcf-protection=none -fPIC -shared -nostdlib -Wl,-Bsymbolic,--build-id=none,-z,noseparate-code -o named.so apart.c
strip -o stripped.so named.so
x86_64-w64-mingw32-gcc -O2 -fno-ident -shared -nostdlib -Wl,-e,0,--no-insert-timestamp,--image-base=0x180000000,--export-all-symbols \
    -o named.dll apart.c
x86_64-w64-mingw32-strip -o stripped.dll named.dll
