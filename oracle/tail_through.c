/* Copyright (c) 2026 Tymofii Kosovskyi
 * SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
 *
 * Functions that end in a call through a pointer, which `-O2` makes a jump: to one of
 * several functions picked before it, to an entry of a table of functions the image
 * holds, and to one of a table built on the stack. The body has to say the call.
 * Built with `-mno-red-zone`: below the stack pointer the table's own stores are lost
 * (a defect of the frame's slots, not of the call).
 *
 * `tail_goto` and `tail_resumed` end in the same instructions, and the jump goes to a
 * label: their bodies have to say that the jump was not followed, and no call.
 *
 * Each callee returns a number of its own, so a call of another is a wrong number
 * (`a_printed_tail_call_goes_where_the_processor_goes.rs`).
 */
#include <stdint.h>

#define CALLEE(name, value) __attribute__((noinline, visibility("hidden"))) uint64_t name(uint64_t a) { return value; }
CALLEE(callee_add, a + 0x1100)
CALLEE(callee_mul, a * 3 + 0x2200)
CALLEE(callee_xor, (a ^ 0x55) + 0x3300)
CALLEE(callee_not, ~a)

typedef uint64_t (*callee)(uint64_t);

uint64_t tail_one_of_three(uint64_t which, uint64_t a) {
    callee f = which == 1 ? callee_add : which == 0 ? callee_mul : callee_xor;
    return f(a);
}

static const callee held[] = {callee_add, callee_mul, callee_xor, callee_not};

uint64_t tail_by_a_table(uint64_t which, uint64_t a) {
    if (which > 3)
        return a;
    return held[which](a);
}

uint64_t tail_by_a_stack_table(uint64_t which, uint64_t a) {
    callee built[] = {callee_not, callee_xor, callee_mul};
    if (which > 2)
        return a + 1;
    return built[which](a);
}

uint64_t tail_goto(uint64_t which, uint64_t a) {
    static const void *const labels[] = {&&one, &&two, &&three, &&four};
    goto *labels[which & 3];
one:
    return a + 0x4400;
two:
    return a * 5;
three:
    return a ^ 0x4402;
four:
    return a - 0x4403;
}

uint64_t tail_resumed(void **state, uint64_t a) {
    if (*state)
        goto **state;
    *state = &&second;
    return a;
second:
    *state = &&third;
    return a + 0x5500;
third:
    *state = 0;
    return a * 7;
}
