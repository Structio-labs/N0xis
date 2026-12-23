/* Copyright (c) 2026 Tymofii Kosovskyi
 * SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
 *
 * Shape: ELF, x86-64, System V — the jump tables MSVC writes for x86-64, whose
 * entries are offsets from one constant base (there, the image's own), with the
 * table a displacement past that base and lying **in the code**, after its
 * function's last instruction:
 *
 *     lea  rB, [rip+base]
 *     mov  eE, dword [rB + rI*4 + (table - base)]
 *     add  rE, rB
 *     jmp  rE
 *
 * and its two-table form, for a sparse `switch`: a byte per value names the
 * entry of the table.
 *
 *     movzx eK, byte [rB + rI + (bytes - base)]
 *     mov   eE, dword [rB + rK*4 + (table - base)]
 *
 * Written in assembler because no compiler of an ELF picks this form; the
 * instructions, the layout and the padding are those of the tables counted in
 * binaries MSVC built. `.Lbase` stands for the image's base.
 *
 * Each case returns a distinct constant, so a case read wrongly is a wrong
 * number, and the processor, running these bytes through `emu_run.c`, says which
 * (`an_image_relative_table_goes_where_the_processor_goes.rs`). The `_table`
 * and `_end` symbols are where each table's bytes begin and end, for the test to
 * ask that no instruction was read out of them.
 */
    .intel_syntax noprefix
    .text
    .p2align 4
.Lbase:
    .fill 64, 1, 0xcc

    .macro begin name
    .globl \name
    .type \name, @function
    .p2align 4, 0xcc
\name:
    .cfi_startproc
    .endm

    .macro end name
    .cfi_endproc
    .size \name, . - \name
    .endm

/* One table. Index (a0 ^ a1) & 7 in `eax`, `cdqe` between the guard and the load,
 * four cases, 4..7 to the default. */
    begin emu_base_switch_one
    mov     eax, edi
    xor     eax, esi
    and     eax, 7
    cmp     eax, 3
    ja      .Lo_default
    cdqe
    lea     rdx, [rip + .Lbase]
    mov     ecx, dword ptr [rdx + rax*4 + (emu_base_one_table - .Lbase)]
    add     rcx, rdx
    jmp     rcx
.Lo_case0:
    mov     eax, 0x1100
    ret
.Lo_case1:
    mov     eax, 0x1101
    ret
.Lo_case2:
    mov     eax, 0x1102
    ret
.Lo_case3:
    mov     eax, 0x1103
    ret
.Lo_default:
    mov     eax, 0x11ff
    ret
    .p2align 2, 0x90
    .globl emu_base_one_table
emu_base_one_table:
    .long .Lo_case0 - .Lbase
    .long .Lo_case1 - .Lbase
    .long .Lo_case2 - .Lbase
    .long .Lo_case3 - .Lbase
    .globl emu_base_one_end
emu_base_one_end:
    end emu_base_switch_one

/* The base added to instead of added: `add rB, rE; jmp rB`. The base's `lea` is in
 * another block, before the guard, and the index, (a0 * 3 + a1) & 7, was taken down by
 * 3 first. */
    begin emu_base_switch_into_base
    lea     r9, [rip + .Lbase]
    lea     r8, [rdi + rdi*2]
    add     r8, rsi
    and     r8d, 7
    sub     r8d, 3
    cmp     r8d, 3
    ja      .Li_default
    mov     r10d, dword ptr [r9 + r8*4 + (emu_base_into_table - .Lbase)]
    add     r9, r10
    jmp     r9
.Li_case0:
    mov     eax, 0x2200
    ret
.Li_case1:
    mov     eax, 0x2201
    ret
.Li_case2:
    mov     eax, 0x2202
    ret
.Li_default:
    mov     eax, 0x22ff
    ret
    .p2align 2, 0x90
    .globl emu_base_into_table
emu_base_into_table:
    .long .Li_case0 - .Lbase
    .long .Li_case2 - .Lbase
    .long .Li_default - .Lbase
    .long .Li_case1 - .Lbase
    .globl emu_base_into_end
emu_base_into_end:
    end emu_base_switch_into_base

/* Two tables. Index (a0 + a1) & 15 in the register the byte is then read into,
 * twelve values over three targets and the default, 12..15 past the guard. The byte
 * load has its two registers the other way about, as MSVC encodes it. */
    begin emu_base_switch_two
    lea     eax, [rdi + rsi]
    and     eax, 15
    cmp     eax, 11
    ja      .Lt_default
    cdqe
    lea     r8, [rip + .Lbase]
    movzx   eax, byte ptr [rax + r8 + (emu_base_two_bytes - .Lbase)]
    mov     ecx, dword ptr [r8 + rax*4 + (emu_base_two_table - .Lbase)]
    add     rcx, r8
    jmp     rcx
.Lt_case0:
    mov     eax, 0x3300
    ret
.Lt_case1:
    mov     eax, 0x3301
    ret
.Lt_case2:
    mov     eax, 0x3302
    ret
.Lt_default:
    mov     eax, 0x33ff
    ret
    .p2align 2, 0x90
    .globl emu_base_two_table
emu_base_two_table:
    .long .Lt_case0 - .Lbase
    .long .Lt_case1 - .Lbase
    .long .Lt_case2 - .Lbase
    .long .Lt_default - .Lbase
emu_base_two_bytes:
    .byte 0, 1, 3, 2, 3, 3, 0, 1, 3, 3, 2, 1
    .globl emu_base_two_end
emu_base_two_end:
    end emu_base_switch_two

/* Two tables, and one register for the index, for the byte it picks and for what the
 * cases give, the default giving the index and the last case the byte: all of it is
 * printed under one name, and by the jump that name holds the byte.
 * Index (a0 & 7) - 1, five values. */
    begin emu_base_switch_renamed
    mov     edx, edi
    and     edx, 7
    sub     edx, 1
    cmp     edx, 4
    ja      .Lr_default
    lea     r9, [rip + .Lbase]
    movsxd  rdx, edx
    movzx   edx, byte ptr [r9 + rdx + (emu_base_renamed_bytes - .Lbase)]
    mov     eax, dword ptr [r9 + rdx*4 + (emu_base_renamed_table - .Lbase)]
    add     rax, r9
    jmp     rax
.Lr_case0:
    mov     edx, 0x6600
    jmp     .Lr_done
.Lr_case1:
    mov     edx, 0x6601
    jmp     .Lr_done
.Lr_case2:
    add     esi, 1
.Lr_default:
.Lr_done:
    lea     eax, [rdx + 1]
    ret
    .p2align 2, 0x90
    .globl emu_base_renamed_table
emu_base_renamed_table:
    .long .Lr_case0 - .Lbase
    .long .Lr_case1 - .Lbase
    .long .Lr_case2 - .Lbase
emu_base_renamed_bytes:
    .byte 2, 0, 1, 1, 2
    .globl emu_base_renamed_end
emu_base_renamed_end:
    end emu_base_switch_renamed

/* A `switch` in a case of another over the same value, with no guard of its own: the
 * first's holds there too, and its jump is on the only way to the second. Three of the
 * values share that case, and the second table has a word for the fourth as well, which
 * no value reaches. Index a0 & 7, four values, the two tables back to back. */
    begin emu_base_switch_nested
    mov     eax, edi
    and     eax, 7
    cmp     eax, 3
    ja      .Ln_default
    lea     rdx, [rip + .Lbase]
    mov     ecx, dword ptr [rdx + rax*4 + (emu_base_nested_table - .Lbase)]
    add     rcx, rdx
    jmp     rcx
.Ln_shared:
    add     esi, esi
    mov     ecx, dword ptr [rdx + rax*4 + (emu_base_nested_inner - .Lbase)]
    add     rcx, rdx
    jmp     rcx
.Ln_case0:
    lea     eax, [rsi + 0x7700]
    ret
.Ln_case1:
    lea     eax, [rsi + 0x7701]
    ret
.Ln_case2:
    mov     eax, 0x7702
    ret
.Ln_case3:
    lea     eax, [rsi + 0x7703]
    ret
.Ln_default:
    mov     eax, 0x77ff
    ret
    .p2align 2, 0x90
    .globl emu_base_nested_table
emu_base_nested_table:
    .long .Ln_shared - .Lbase
    .long .Ln_shared - .Lbase
    .long .Ln_case2 - .Lbase
    .long .Ln_shared - .Lbase
emu_base_nested_inner:
    .long .Ln_case0 - .Lbase
    .long .Ln_case1 - .Lbase
    .long .Ln_case2 - .Lbase
    .long .Ln_case3 - .Lbase
    .globl emu_base_nested_end
emu_base_nested_end:
    end emu_base_switch_nested

/* A table with code of its function after it: the default is past the table, and its
 * first bytes are what an instruction read out of the table's last word would take.
 * Index a0 & 7, three cases. */
    begin emu_base_switch_mid
    mov     ecx, edi
    and     ecx, 7
    cmp     ecx, 2
    ja      .Lm_default
    lea     rdx, [rip + .Lbase]
    mov     eax, dword ptr [rdx + rcx*4 + (emu_base_mid_table - .Lbase)]
    add     rax, rdx
    jmp     rax
.Lm_case0:
    mov     eax, 0x4400
    ret
.Lm_case1:
    mov     eax, 0x4401
    ret
.Lm_case2:
    mov     eax, 0x4402
    ret
    .p2align 2, 0x90
    .globl emu_base_mid_table
emu_base_mid_table:
    .long .Lm_case0 - .Lbase
    .long .Lm_case1 - .Lbase
    .long .Lm_case2 - .Lbase
    .globl emu_base_mid_end
emu_base_mid_end:
.Lm_default:
    lea     eax, [rsi + rsi*2]
    xor     eax, 0x44ff
    ret
    end emu_base_switch_mid

/* The base taken once above a loop, in a register an early exit gives back before the
 * loop begins, so that nothing next to the dispatch, nor the last instruction before it
 * to write the register, says what it holds: every way to it does. Three rounds, each by
 * the low three bits of a0, less 1, worked out twice, for the guard and for the table. */
    begin emu_base_switch_loop
    push    rbx
    lea     rbx, [rip + .Lbase]
    mov     r9d, 3
    mov     eax, 0x5500
    test    edi, edi
    jne     .Ll_round
    pop     rbx
    ret
.Ll_round:
    mov     r8d, edi
    and     r8d, 7
    lea     edx, [r8 - 1]
    cmp     edx, 2
    ja      .Ll_next
    lea     edx, [r8 - 1]
    movsxd  rdx, edx
    mov     ecx, dword ptr [rbx + rdx*4 + (emu_base_loop_table - .Lbase)]
    add     rcx, rbx
    jmp     rcx
.Ll_case0:
    lea     eax, [rax + rax*2 + 1]
    jmp     .Ll_next
.Ll_case1:
    lea     eax, [rax + rsi*4]
    jmp     .Ll_next
.Ll_case2:
    xor     eax, 0x550
.Ll_next:
    shr     edi, 2
    dec     r9d
    jne     .Ll_round
    pop     rbx
    ret
    .p2align 2, 0x90
    .globl emu_base_loop_table
emu_base_loop_table:
    .long .Ll_case0 - .Lbase
    .long .Ll_case1 - .Lbase
    .long .Ll_case2 - .Lbase
    .globl emu_base_loop_end
emu_base_loop_end:
    end emu_base_switch_loop

    .section .note.GNU-stack,"",@progbits
