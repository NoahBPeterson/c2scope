// frame alignment (docs/c2/c2force.md "Frame alignment"): tiny has no 8-byte local, dbl is aligned by c2 itself
#include <stdio.h>
__declspec(noinline) int g(int *p, int *q) { return p[1] * 3 + q[2]; }
__declspec(noinline) void h(double *a, double *b) { *a += *b / 8; }
__declspec(noinline) int tiny(int a, int b)
{
    int x[4], y[4], i, s = 0;
    for (i = 0; i < 4; i++) { x[i] = a + i; y[i] = b * i; }
    s = g(x, y);
    for (i = 0; i < 4; i++) s += x[i] ^ y[i];
    return s + g(y, x);
}
__declspec(noinline) double dbl(double *p, int n)
{
    double a = 0, b = 1; int i;
    for (i = 0; i < n; i++) { a += p[i]; b *= p[i]; h(&a, &b); }
    return a + b;
}
int main(int c, char **v)
{
    double d[5] = { 1.5, 2.25, 3, 0.5, 7 };
    printf("%d %d %.6f\n", tiny(c, 7), tiny(-3, c + 40), dbl(d, 5));
    return 0;
}
