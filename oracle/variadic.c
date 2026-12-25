// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// Variadic functions, whose bodies read the registers their dots bring: a prologue saves
// every argument register no parameter is named for, and `va_arg` reads them back. The test
// `every_name_a_body_reads_is_explained` prints each, compiles what is printed, and calls
// both with the same arguments. Of a `double` only its bits are taken, so that what is
// tested is where a value came from and not how arithmetic prints.
#include <stdarg.h>
#include <stdint.h>
#include <string.h>

#define E __attribute__((visibility("default"), noinline))

E int64_t va_integers(int n, ...) {
    va_list v;
    int64_t s = 1;
    va_start(v, n);
    while (n-- > 0) s = s * 3 + va_arg(v, int64_t);
    va_end(v);
    return s;
}
// One bit of `kinds` for each argument: a `double`, or an integer.
E int64_t va_both(uint64_t kinds, uint64_t n, ...) {
    va_list v;
    int64_t s = 1;
    va_start(v, n);
    for (; n; n--, kinds >>= 1) {
        int64_t one;
        if (kinds & 1) {
            double d = va_arg(v, double);
            memcpy(&one, &d, sizeof one);
        } else {
            one = va_arg(v, int64_t);
        }
        s = (s << 7 | (uint64_t)s >> 57) ^ one;
    }
    va_end(v);
    return s;
}
