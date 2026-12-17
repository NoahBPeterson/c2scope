/* runs f.cpp: what each function returns and calls, for the forced and the unforced object (tests: c2force17) */
#include <stdio.h>
extern "C" {
int v1, v2, v3; double d1 = 0.75, d2, d3; static unsigned H = 17; static int depth;
static void mix(int x) { H = H * 31 + (unsigned)x; }
int g(int x) { mix(x); return (x & 7) + 1; }
int h(int x, int y) { mix(x * 3 + y); return (x ^ (y * 5)) & 0xffff; }
double fd(double x) { mix((int)(x * 16)); return x * 0.5; }
int tm(int, int); int cm(int, int *, int); int sw(int, int, int); int rc(int, int); double fp(double, double, int);
int in(int, int);
}
int main()
{
    int a, b, p[12];
    for (a = -3; a < 5; a++)
        for (b = -2; b < 4; b++) {
            int i; for (i = 0; i < 12; i++) p[i] = (i * 7 + a * b) % 5 + (i == 9 ? -b : 1);
            mix(tm(a, b)); mix(v1); mix(v2); mix(v3); mix(cm(a, p, 12)); mix(sw(a, b, a + 2)); mix(v1); mix(v2);
            mix(rc(a, b + 2)); mix((int)(fp(a * 0.25, b * 0.5, b + 3) * 64)); mix((int)(d2 * 64)); mix(in(a, b));
        }
    printf("%u\n", H);
    return 0;
}
