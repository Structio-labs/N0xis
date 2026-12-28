#!/bin/sh
# Copyright (c) 2026 Tymofii Kosovskyi
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
# Rebuilds the image of `gcc_pads_of_a_pe64_are_where_the_compiler_put_them.rs`, and
# records the call-site tables the compiler wrote for it: each range and its pad, as the
# labels of its assembly, at the addresses `nm` gives those labels in the image.
# Run from this directory.
set -eu
x86_64-w64-mingw32-g++ -O2 -fno-ident -S -o catcher.s catcher.cpp
x86_64-w64-mingw32-gcc -Wa,-L -shared -nostdlib -Wl,-e,0,--no-insert-timestamp,--image-base=0x180000000 \
    -o catcher.dll catcher.s stand_ins.c
python3 - > ranges.txt <<'P'
import re, subprocess
at = {}
for line in subprocess.run(["x86_64-w64-mingw32-nm", "catcher.dll"], capture_output=True, text=True, check=True).stdout.splitlines():
    if len(words := line.split()) == 3:
        at[words[2]] = int(words[0], 16)
print("# function, first address, end, landing pad (- where the table says there is none)")
for name, body in re.findall(r"^\t\.seh_proc\t(\S+)\n(.*?)^\t\.seh_endproc", open("catcher.s").read(), re.S | re.M):
    for table in re.findall(r"^\.LLSDACSB\w+:\n(.*?)^\.LLSDACSE", body, re.S | re.M):
        fields = re.findall(r"\.uleb128 (\S+)", table)
        for first, length, pad, _action in zip(*[iter(fields)] * 4):
            ends = [first.split("-")[0], length.split("-")[0], pad.split("-")[0]]
            print(name, *("-" if label == "0" else hex(at[label]) for label in ends))
P
x86_64-w64-mingw32-strip catcher.dll
rm catcher.s
