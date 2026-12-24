// Landing pads whose values the source says: each `lp_*` below calls something that throws,
// and what its cleanup or its handler hands to `lp_note` is a value the source names. The
// callees are in `landing_pads_callees.cpp`, so no compiler sees into them; `lp_note` writes
// down what it was given, and the processor's word is that list.
//
// Built by g++ and clang++, at -O0 and -O2, as a library
// (`a_landing_pad_is_given_what_the_unwinder_brings.rs`).

extern "C" {
long lp_may(long which);          // Throws an int when `which` is the call chosen.
long lp_mix(long);                // What the compiler cannot work out by itself.
void lp_note(long tag, long value) noexcept;
void lp_fill(long *four, long from);
long lp_after(long);
long lp_many(long, long, long, long, long, long, long, long, long which);
}

struct Held {
    long value;
    ~Held() { lp_note(1, value); }
};

struct Built {
    long x[5];
    Built(long);                  // Throws when the call chosen is the fourth.
};

struct Slots {
    long x[4];
    ~Slots() { lp_note(4, x[1]); }
};

extern "C" {

// A pad reached from one call: it notes `lp_mix(a)`.
long lp_one(long a) {
    Held h{lp_mix(a)};
    lp_may(1);
    return lp_after(h.value);
}

// One pad for two calls, and the value written between them: `lp_mix(a)` where the first
// throws, `lp_mix(a + 7)` where the second does. No single one of them is right.
long lp_two(long a) {
    Held h{lp_mix(a)};
    lp_may(1);
    h.value = lp_mix(a + 7);
    lp_may(2);
    return lp_after(h.value);
}

// The memory `new` gave is given back when the constructor throws.
Built *lp_new(long a) { return new Built(a); }

// Caught by value, and on with the function: what was caught is no value of the call.
long lp_catch(long a) {
    long r = lp_mix(a);
    long s = 0;
    try {
        s = lp_may(1);
    } catch (int e) {
        s = e + r;
    }
    return lp_after(s);
}

// The pad reads a slot of the frame a callee wrote.
long lp_slot(long a) {
    Slots s;
    lp_fill(s.x, a);
    lp_may(1);
    return lp_after(s.x[2]);
}

// A handler in a handler, a cleanup between them, and values of both depths.
long lp_nested(long a) {
    long outer = lp_mix(a);
    try {
        Held h{lp_mix(a + 1)};
        try {
            lp_may(1);
        } catch (int e) {
            lp_note(2, e + outer);
            lp_may(2);
        }
        lp_may(3);
    } catch (int e) {
        lp_note(3, e - outer);
    }
    return lp_after(outer);
}

// A handler that goes on with the loop: what the pad reads was written on the way round.
long lp_loop(long a) {
    long s = lp_mix(a);
    for (long i = 1; i < 4; i++) {
        try {
            s += lp_may(i);
        } catch (int e) {
            s = s * 2 + e + i;
        }
    }
    return lp_after(s);
}

// Arguments on the stack for the call that throws. Where the compiler pushes them, the
// unwinder takes them off, and the stack pointer in the pad is not the one of the call.
long lp_pushed(long a) {
    Slots s;
    lp_fill(s.x, a);
    lp_many(1, 2, 3, 4, 5, 6, 7, 8, 1);
    return lp_after(s.x[2]);
}

}
