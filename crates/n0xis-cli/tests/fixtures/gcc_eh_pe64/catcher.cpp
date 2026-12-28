// Functions that catch, clean up and do neither, for the exception tables GCC writes into a
// PE64 (build.sh). Nothing here is run: the runtime's functions are the stand-ins of stand_ins.c.
#define APART __attribute__((dllexport, noipa))

extern "C" APART int may_throw(int n) { asm(""); return n * 3; }
extern "C" APART void let_go(int n) { asm("" : : "r"(n)); }
struct Holds {
    int n;
    ~Holds() { let_go(n); }
};

extern "C" APART int catches(int n) {
    try {
        return may_throw(n);
    } catch (int e) {
        return -e;
    }
}
extern "C" APART int cleans_up(int n) {
    Holds h{n};
    return may_throw(n) + h.n;
}
extern "C" APART int catches_two_kinds_in_a_loop(int n) {
    int sum = 0;
    for (int i = 0; i < n; i++) {
        Holds h{i};
        try {
            sum += may_throw(i);
            sum ^= may_throw(sum);
        } catch (int e) {
            sum -= e;
        } catch (char c) {
            sum += c;
        }
    }
    return sum;
}
extern "C" APART int does_neither(int n) { return may_throw(n) + 1; }
