// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// C11 atomics in every width: what a compiler makes of an exchange, an addition whose
// old value is wanted and one whose value is not, a compare-and-exchange asked once, and
// the loop around one that every other atomic operation is written as.
// `decomp-behaviour/behave.py --only atomics` compiles this at gcc and clang -O1 and -O2,
// asks the engine for each body, and runs body and source on the same inputs: what is
// returned, and the buffer `p` points into afterwards.
//
// Every value is passed as a whole register and narrowed inside, as in `muldiv.c`.
#include <stdatomic.h>
#include <stdint.h>

#define E __attribute__((visibility("default"), noinline))
typedef uint64_t W;
#define AT(T) ((_Atomic T *)p)

E W at_xadd8(void *p, W v) { return (uint8_t)atomic_fetch_add(AT(uint8_t), (uint8_t)v); }
E W at_xadd16(void *p, W v) { return (uint16_t)atomic_fetch_add(AT(uint16_t), (uint16_t)v); }
E W at_xadd32(void *p, W v) { return atomic_fetch_add(AT(uint32_t), (uint32_t)v); }
E W at_xadd64(void *p, W v) { return atomic_fetch_add(AT(uint64_t), v); }
E W at_xsub32(void *p, W v) { return atomic_fetch_sub(AT(uint32_t), (uint32_t)v); }
E W at_add_new32(void *p, W v) { return (uint32_t)(atomic_fetch_add(AT(uint32_t), (uint32_t)v) + (uint32_t)v); }
E void at_add_only32(void *p, W v) { atomic_fetch_add(AT(uint32_t), (uint32_t)v); }
E W at_release(void *p) { return atomic_fetch_sub(AT(uint32_t), 1) == 1; }

E W at_swap8(void *p, W v) { return atomic_exchange(AT(uint8_t), (uint8_t)v); }
E W at_swap32(void *p, W v) { return atomic_exchange(AT(uint32_t), (uint32_t)v); }
E W at_swap64(void *p, W v) { return atomic_exchange(AT(uint64_t), v); }
E void at_store32(void *p, W v) { atomic_store(AT(uint32_t), (uint32_t)v); }
// A store of its own, then an exchange that reads it back: memory is read again.
E W at_store_then_swap(void *p, W v) {
    atomic_store_explicit(AT(uint64_t), v + 1, memory_order_relaxed);
    return atomic_exchange(AT(uint64_t), v);
}

E W at_cas32(void *p, W want, W v) {
    uint32_t expected = (uint32_t)want;
    return atomic_compare_exchange_strong(AT(uint32_t), &expected, (uint32_t)v);
}
E W at_cas64(void *p, W want, W v) { return atomic_compare_exchange_strong(AT(uint64_t), &want, v); }
// What memory held, whether or not it was what was wanted, and the same where it is found.
E W at_cas_seen32(void *p, W want, W v) {
    uint32_t expected = (uint32_t)want;
    atomic_compare_exchange_strong(AT(uint32_t), &expected, (uint32_t)v);
    return expected;
}
E W at_cas_found32(void *p, W v) {
    uint32_t expected = *(uint32_t *)p;
    W swapped = atomic_compare_exchange_strong(AT(uint32_t), &expected, (uint32_t)v);
    return swapped * 3 + expected;
}

E W at_mul32(void *p, W v) {
    uint32_t old = atomic_load(AT(uint32_t));
    while (!atomic_compare_exchange_weak(AT(uint32_t), &old, old * (uint32_t)v)) {}
    return old;
}
E W at_max64(void *p, W v) {
    uint64_t old = atomic_load(AT(uint64_t));
    while (old < v && !atomic_compare_exchange_weak(AT(uint64_t), &old, v)) {}
    return old;
}
E W at_and32(void *p, W v) { return atomic_fetch_and(AT(uint32_t), (uint32_t)v); }
E W at_or_test64(void *p, W v) { return (atomic_fetch_or(AT(uint64_t), v) & 0xff) != 0; }
E W at_xor8(void *p, W v) { return atomic_fetch_xor(AT(uint8_t), (uint8_t)v); }
E W at_nand16(void *p, W v) {
    uint16_t old = atomic_load(AT(uint16_t));
    while (!atomic_compare_exchange_weak(AT(uint16_t), &old, (uint16_t)~(old & v))) {}
    return old;
}
