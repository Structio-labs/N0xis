/* Copyright (c) 2026 Tymofii Kosovskyi
 * SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
 *
 * Shape: ELF, x86-64, System V — the cases of a label-relative jump table (the
 * form of `label_switch.S`) call a function and meet again, and what follows the
 * meeting calls a function whose arguments nothing states:
 *
 *     case 0:  call ext_first        ; rsi, rdx: what the callee left
 *     case 1:  call ext_second
 *     case 2:  mov  esi, 7
 *     other:   (rsi is the second parameter)
 *     after:   call ext_sink(x, rsi)
 *
 * At the meeting `rsi` holds nothing along the two cases that called: the
 * convention lets a callee leave anything in it. Leaving SSA made a copy along
 * each of those paths out of the version the call's clobber defines, a line the
 * text hides, so the body printed `rsi.5 = rsi.3;` out of a name no line
 * assigns. Such meetings became common once a label-relative table was read:
 * cases that had been roots of their own came to merge.
 *
 * Written in assembler so the cases are exactly these; the `.cfi_*` directives
 * give the function the extent the image states, which the table is checked
 * against. The callees are undefined: the library is linked without them, so
 * nothing says how many arguments `ext_sink` takes.
 */
    .intel_syntax noprefix
    .text

/* switch_call_merge(selector, x): index selector & 7, four cases, 4..7 to the
 * default. */
    .globl switch_call_merge
    .type switch_call_merge, @function
    .p2align 4
switch_call_merge:
.Lm_start:
    .cfi_startproc
    push    rbx
    .cfi_def_cfa_offset 16
    .cfi_offset rbx, -16
    mov     rbx, rsi
    and     edi, 7
    cmp     edi, 3
    ja      .Lm_merge
    mov     eax, edi
    lea     rdx, [rip + .Lm_table]
    mov     edx, dword ptr [rdx + rax*4]
    lea     r10, [rip + .Lm_start]
    add     rdx, r10
    jmp     rdx
.Lm_case0:
    call    ext_first@PLT
    jmp     .Lm_merge
.Lm_case1:
    call    ext_second@PLT
    jmp     .Lm_merge
.Lm_case2:
    mov     esi, 7
    jmp     .Lm_merge
.Lm_case3:
    mov     edx, 9
.Lm_merge:
    mov     rdi, rbx
    call    ext_sink@PLT
    pop     rbx
    .cfi_def_cfa_offset 8
    ret
    .cfi_endproc
    .size switch_call_merge, . - switch_call_merge

    .section .rodata
    .p2align 2
.Lm_table:
    .long .Lm_case0 - .Lm_start
    .long .Lm_case1 - .Lm_start
    .long .Lm_case2 - .Lm_start
    .long .Lm_case3 - .Lm_start

    .section .note.GNU-stack,"",@progbits
