/* Copyright (c) 2026 Tymofii Kosovskyi
 * SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
 *
 * Shape: ELF, x86-64, System V — a jump table whose entries are offsets from a
 * **code label**, not from the table:
 *
 *     lea  rT, [rip+table]          ; the table, in .rodata
 *     mov  eE, dword [rT + rI*4]    ; or movsxd
 *     lea  rB, [rip+label]          ; a label in the function's code
 *     add  rE, rB
 *     jmp  rE
 *
 * The form a JIT emits (the label is often the function's own start). Read as
 * the table's own offsets it names addresses in data, and as the nearest `lea`
 * it names the code at the label as a table: both were what the engine did.
 *
 * Written in assembler because no C compiler here picks this form. Each case
 * returns a distinct constant, so a case read wrongly is a wrong number, and the
 * processor, running these bytes through `emu_run.c`, says which. The index is
 * mixed from two arguments so that the driver's argument walk reaches every
 * case and the default (`a_label_relative_table_goes_where_the_processor_goes.rs`).
 *
 * The `.cfi_*` directives give each function the unwind entry the image states
 * its extent by: the table is accepted only where every case is an instruction
 * start inside it.
 */
    .intel_syntax noprefix
    .text

/* The shape exactly: the label is the function's start, the table's `lea` first,
 * `mov` (zero-extended) entries, all offsets forward. Index (a0 ^ a1) & 7, four
 * cases, 4..7 to the default. */
    .globl emu_label_switch_start
    .type emu_label_switch_start, @function
    .p2align 4
emu_label_switch_start:
.Lstart:
    .cfi_startproc
    mov     ecx, edi
    xor     ecx, esi
    and     ecx, 7
    cmp     ecx, 3
    ja      .Ls_default
    mov     eax, ecx
    lea     rdx, [rip + .Ls_table]
    mov     edx, dword ptr [rdx + rax*4]
    lea     r10, [rip + .Lstart]
    add     rdx, r10
    jmp     rdx
.Ls_case0:
    mov     eax, 0x1100
    ret
.Ls_case1:
    mov     eax, 0x1101
    ret
.Ls_case2:
    mov     eax, 0x1102
    ret
.Ls_case3:
    mov     eax, 0x1103
    ret
.Ls_default:
    mov     eax, 0x11ff
    ret
    .cfi_endproc
    .size emu_label_switch_start, . - emu_label_switch_start

/* The other order and widening: the label's `lea` first, `movsxd` entries, the
 * label in the middle of the function with two cases before it (negative
 * offsets), and other registers. Index (a0 + a1) & 7, four cases. */
    .globl emu_label_switch_back
    .type emu_label_switch_back, @function
    .p2align 4
emu_label_switch_back:
    .cfi_startproc
    jmp     .Lb_dispatch
.Lb_case0:
    mov     eax, 0x2200
    ret
.Lb_case1:
    mov     eax, 0x2201
    ret
.Lb_dispatch:
    lea     r8, [rdi + rsi]
    and     r8d, 7
    cmp     r8d, 3
    ja      .Lb_default
    lea     r11, [rip + .Lb_label]
    lea     r9, [rip + .Lb_table]
    movsxd  rcx, dword ptr [r9 + r8*4]
    add     rcx, r11
    jmp     rcx
.Lb_label:
.Lb_case2:
    mov     eax, 0x2202
    ret
.Lb_case3:
    mov     eax, 0x2203
    ret
.Lb_default:
    mov     eax, 0x22ff
    ret
    .cfi_endproc
    .size emu_label_switch_back, . - emu_label_switch_back

    .section .rodata
    .p2align 2
.Ls_table:
    .long .Ls_case0 - .Lstart
    .long .Ls_case1 - .Lstart
    .long .Ls_case2 - .Lstart
    .long .Ls_case3 - .Lstart
.Lb_table:
    .long .Lb_case0 - .Lb_label
    .long .Lb_case1 - .Lb_label
    .long .Lb_case2 - .Lb_label
    .long .Lb_case3 - .Lb_label

    .section .note.GNU-stack,"",@progbits
