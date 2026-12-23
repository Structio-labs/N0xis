// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
//
// `switch` through a jump table as a compiler writes it with no optimization. gcc works
// out the offset into the table before the read (`lea rdx,[rax*4]; ...; mov eax,[rdx+rax]`)
// and clang keeps the index in the frame past the guard (`sub rax,7; ja`). The printed body
// switched on the address the jump goes to, under labels that were the index's.
//
// Each case returns its own constant, so the processor says which case a value takes.

#include <stdint.h>

uint64_t o0_switch_index(uint64_t a) {
    switch ((unsigned)a) {
        case 0: return 1009;
        case 1: return 1013;
        case 2: return 1019;
        case 3: return 1021;
        case 4: return 1031;
        case 5: return 1033;
        case 6: return 1039;
        case 7: return 1049;
        case 8: return 1051;
        case 9: return 1061;
        case 10: return 1063;
        case 11: return 1069;
        default: return 7;
    }
}

// The table's index is not the value: the lowest case is taken off first, and the table
// has holes that go to the default.
uint64_t o0_switch_from_ten(uint64_t a) {
    switch ((int)a) {
        case 10: return 1087;
        case 11: return 1091;
        case 12: return 1093;
        case 13: return 1097;
        case 14: return 1103;
        case 16: return 1117;
        case 17: return 1123;
        case 18: return 1129;
        case 19: return 1151;
        case 20: return 1153;
        case 21: return 1163;
        case 22: return 1171;
        default: return 7;
    }
}

// The index is 64 bits wide.
uint64_t o0_switch_wide(uint64_t a) {
    switch (a) {
        case 0: return 1181;
        case 1: return 1187;
        case 2: return 1193;
        case 3: return 1201;
        case 5: return 1217;
        case 6: return 1223;
        case 7: return 1229;
        case 8: return 1231;
        case 9: return 1237;
        case 10: return 1249;
        case 11: return 1259;
        case 12: return 1277;
        default: return 7;
    }
}
