/* Two functions whose stack slots gcc addresses from rsp. In `two_places` rsp stands
 * 16 bytes lower once two arguments are pushed, and what the instructions reach at
 * rsp+8 before that is `late`, and after it the pushed 7. In `one_place` rsp moves only
 * at the start and at the end.
 * Built with: gcc -O1 -fPIC -shared -nostdlib -fno-stack-protector -fcf-protection=none
 *             -fno-asynchronous-unwind-tables -fno-optimize-sibling-calls
 *             -o slot_names.so slot_names.c
 * Addresses (nm): two_places 0x1030, one_place 0x10a4. */
extern long fill(long *a);
extern long sum(long a, long b, long c, long d, long e, long f, long g, long h);

long two_places(long n) {
    long last, given = n * 3, late;
    fill(&given);
    long r = sum(n, 1, 2, 3, 4, 5, fill(&late), 7);
    fill(&last);
    return r + given - late * last;
}

long one_place(long n) {
    long given = n * 3, late;
    fill(&given);
    fill(&late);
    return given - late;
}
