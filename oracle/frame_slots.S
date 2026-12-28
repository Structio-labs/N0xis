# Copyright (c) 2026 Tymofii Kosovskyi
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
# One stack slot, reached by more than one address: the shapes no C compiler can be
# asked for by name. Each function is called by frame_slots.c, which prints what the
# processor returned; `a_stack_slot_has_one_address.rs` runs the recovered IR of the
# same bytes against that. The frames are LLVM's and MSVC's for Windows (`lea
# rbp,[rsp+0x40]`, an object in the middle), called here by the System V convention.
.intel_syntax noprefix
.text

.macro FN name
.globl \name
.type \name,@function
\name:
.endm
.macro END name
.size \name,.-\name
.endm
.macro FRAME name
FN \name
    push rbp
    sub rsp,0x80
    lea rbp,[rsp+0x40]
.endm
.macro LEAVE name
    add rsp,0x80
    pop rbp
    ret
END \name
.endm
# rbp is the stack pointer after the push: entry is 16 bytes over it.
.macro PLAIN name
FN \name
    push rbp
    mov rbp,rsp
    sub rsp,0x40
.endm
.macro DROP name
    mov rsp,rbp
    pop rbp
    ret
END \name
.endm

# --- the address of an object is passed on: all of it is, not its first byte.

FRAME fs_dropped            # the callee reads three fields
    mov [rbp+0x10],rdi
    mov [rbp+0x18],rsi
    mov [rbp+0x20],rdx
    lea rdi,[rbp+0x10]
    call fs_sum
LEAVE fs_dropped

FRAME fs_stale              # the callee writes the second field
    mov [rbp+0x10],rdi
    mov [rbp+0x18],rsi
    mov qword ptr [rbp+0x20],0
    lea rdi,[rbp+0x10]
    call fs_bump
    mov rax,[rbp+0x18]
LEAVE fs_stale

FRAME fs_ended              # an end pointer: the object lies below it
    mov [rbp+0x10],rdi
    mov [rbp+0x18],rsi
    mov [rbp+0x20],rdx
    lea rdi,[rbp+0x28]
    call fs_backward
LEAVE fs_ended

FRAME fs_after_a_folded_call # the result is used by the next instruction alone
    mov [rbp+0x10],rdi
    mov [rbp+0x18],rsi
    mov [rbp+0x20],rdx
    lea rdi,[rbp+0x10]
    call fs_bump
    add rax,1
    mov rcx,[rbp+0x18]
    add rax,rcx
LEAVE fs_after_a_folded_call

FN fs_given_back            # a pointer the callee gives back is into this frame
    push rbx
    sub rsp,0x20
    mov rbx,rsi
    lea rdi,[rsp+8]
    call fs_same
    mov qword ptr [rax],7
    mov [rsp+8],rbx
    mov rax,[rax]
    add rsp,0x20
    pop rbx
    ret
END fs_given_back

# --- one slot, named through rsp and through rbp = rsp + 0x40.

FRAME fs_one_slot
    mov [rsp+0x50],rdi
    mov rax,[rbp+0x10]
LEAVE fs_one_slot

FRAME fs_rewritten
    mov [rbp+0x10],rdi
    mov [rsp+0x50],rsi
    mov rax,[rbp+0x10]
LEAVE fs_rewritten

FRAME fs_handed
    mov [rbp+0x10],rdi
    mov [rsp+0x58],rsi
    mov [rsp+0x60],rdx
    lea rdi,[rbp+0x10]
    call fs_sum
LEAVE fs_handed

FN fs_pushed                # one slot before and after a push moves rsp
    sub rsp,0x18
    mov [rsp+8],rdi
    push rsi
    mov [rsp+0x10],rsi
    pop rax
    mov rax,[rsp+8]
    add rsp,0x18
    ret
END fs_pushed

# --- an address nothing in the bytes gives an offset to.

PLAIN fs_merged             # two depths meet: rsp+0x20 is rbp-0x30 or rbp-0x20
    mov [rbp-0x30],rsi
    test rdi,rdi
    je 1f
    sub rsp,0x10
1:  mov [rsp+0x20],rdx
    mov rax,[rbp-0x30]
DROP fs_merged

PLAIN fs_allocated          # rsp goes down by an argument, and the block is written
    mov [rbp-0x30],rsi
    lea rax,[rdi+0x40]
    sub rsp,rax
    mov [rsp+0x20],rdx
    mov rax,[rbp-0x30]
    add rax,[rsp+0x20]
DROP fs_allocated

PLAIN fs_aligned            # rbp-0x38 rounded down to 16 is rbp-0x40
    add rsp,8
    and rsp,-16
    mov [rbp-0x30],rdi
    mov [rsp+0x10],rsi
    mov rax,[rbp-0x30]
DROP fs_aligned

PLAIN fs_aligned_read       # written through the rounded rsp, read through rbp
    add rsp,8
    and rsp,-16
    mov [rsp+0x10],rdi
    mov rax,[rbp-0x30]
DROP fs_aligned_read

PLAIN fs_index_read         # an array element by a computed index
    mov [rsp+8],rsi
    mov [rsp+0x10],rdx
    mov rax,[rsp+rdi*8+8]
DROP fs_index_read

PLAIN fs_index_write
    mov [rsp+8],rsi
    mov [rsp+rdi*8+8],rdx
    mov rax,[rsp+8]
DROP fs_index_write

PLAIN fs_walk_write         # a pointer stepped over an array
    mov [rsp+0x18],rsi
    lea rax,[rsp+8]
    lea rcx,[rsp+0x20]
1:  mov [rax],rdi
    add rax,8
    cmp rax,rcx
    jne 1b
    mov rax,[rsp+0x18]
DROP fs_walk_write

PLAIN fs_walk_read
    mov [rsp+8],rdi
    mov [rsp+0x10],rsi
    mov [rsp+0x18],rdx
    lea rdx,[rsp+8]
    lea rcx,[rsp+0x20]
    xor eax,eax
1:  imul rax,rax,10
    add rax,[rdx]
    add rdx,8
    cmp rdx,rcx
    jne 1b
DROP fs_walk_read
.section .note.GNU-stack,"",@progbits
