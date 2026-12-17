/* runs t.cpp: as drvf.cpp */
#include <stdio.h>
extern "C" {
int v1, v2, v3, v4; static unsigned H = 17;
static void mix(int x) { H = H * 31 + (unsigned)x; }
int g(int x) { mix(x == (int)&v3 || x == (int)(&v3 + 1) ? 5 : x); return (x & 7) + 1; }
int h(int x, int y) { if (x == (int)&v3) x = 3; mix(x * 3 + y); return (x ^ (y * 5)) & 0xffff; }
int tj(int, int); int ce(int *, int, int); int ad(int, int); int cs(int, int); int un(int, int);
}
int main()
{
    static int p[64]; int a, b;
    for (a = 0; a < 64; a++) p[a] = a * 37 % 29;
    for (a = 0; a < 6; a++)
        for (b = 0; b < 4; b++) {
            mix(tj(a, b)); mix(v1); mix(v2); mix(v3); mix(v4); mix(ce(p, a < 5 ? a : 1, b)); mix(v1); mix(v2);
            mix(ad(a, b)); mix(v1); mix(v2); mix(cs(a, b)); mix(un(a, b));
        }
    printf("%u\n", H);
    return 0;
}
