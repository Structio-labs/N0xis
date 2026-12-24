// What `landing_pads.cpp` calls, apart from it: `lp_choose(n)` picks the call that throws,
// and `lp_noted` gives what was written down.

#include <cstddef>
#include <cstdlib>
#include <new>

struct Built {
    long x[5];
    Built(long);
};

extern "C" {
static long chosen, count, tags[16], values[16];
static void *given;
void lp_choose(long which) { chosen = which; count = 0; }
long lp_noted(long *tag, long *value) {
    for (long i = 0; i < count; i++) tag[i] = tags[i], value[i] = values[i];
    return count;
}
void lp_note(long tag, long value) noexcept {
    if (count < 16) tags[count] = tag, values[count] = value, count++;
}
long lp_may(long which) {
    if (which == chosen) throw int(1000 + which);
    return which * 5;
}
long lp_many(long, long, long, long, long, long, long, long, long which) { return lp_may(which); }
long lp_mix(long v) { return v * 3 + 1; }
void lp_fill(long *four, long from) {
    for (long i = 0; i < 4; i++) four[i] = from + i * 10;
}
long lp_after(long v) { return v + 1; }
}

Built::Built(long a) {
    lp_note(5, this == given);
    if (chosen == 4) throw 1004;
    x[0] = a;
}

// The library's own, so that what is given back is written down too: whether it is what was
// given last.
void *operator new(std::size_t n) { return given = std::malloc(n); }
void operator delete(void *p) noexcept { lp_note(6, p == given); std::free(p); }
void operator delete(void *p, std::size_t) noexcept { lp_note(6, p == given); std::free(p); }
