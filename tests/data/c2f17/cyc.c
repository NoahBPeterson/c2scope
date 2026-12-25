/* Cyclic stack-slot permutation probe for c2force 17.00-x86 (2-cycle, 3-cycle, 5-cycle, and sswap @IDX). */
#include <stdio.h>

static unsigned H = 23;
__declspec(noinline) static void touch(int *p) { H = H * 31 + (unsigned)*p; *p = (int)(H & 0x3fff); }
__declspec(noinline) static int use3(int x, int y, int z) { return x * 3 + y * 5 + z * 7; }

/* Five live address-taken 4-byte locals (each its own 4-byte colour/singleton overlay) so a 2-, 3-, or 5-cycle
 * exercises simultaneous validation and two-pass overlay-list updates across every slot in the cycle. */
__declspec(noinline) int cyc5(int n)
{
    int a = n + 1, b = n + 2, c = n + 3, d = n + 4, e = n + 5;
    touch(&a); touch(&b); touch(&c); touch(&d); touch(&e);
    return a + 2 * b + 3 * c + 4 * d + 5 * e;
}

/* Three parameters whose homes (+8, +12, +16) are dead after use3, plus locals that c2 can swap with them. */
__declspec(noinline) int cyc_par(int p0, int p1, int p2)
{
    int r = use3(p0, p1, p2);
    int a = r + 1, b = r + 2, c = r + 3;
    touch(&a); touch(&b); touch(&c);
    return r + a + 2 * b + 3 * c;
}

int main(void)
{
    int i;
    for (i = 0; i < 12; i++) {
        H = H * 31 + (unsigned)cyc5(i);
        H = H * 31 + (unsigned)cyc_par(i, i + 1, i + 2);
    }
    printf("%u\n", H);
    return 0;
}
