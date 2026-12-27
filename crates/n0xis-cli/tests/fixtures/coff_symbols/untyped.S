# Copyright (c) 2026 Tymofii Kosovskyi
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
# A function whose type was not written, and nothing that calls it says more: the
# table states nothing of what it is.
#ifdef __i386__
    .globl _untyped
_untyped:
    movl 4(%esp), %eax
#else
    .globl untyped
untyped:
    movl %ecx, %eax
#endif
    addl $5, %eax
    ret
