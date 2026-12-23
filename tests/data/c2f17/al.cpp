// frame alignment (docs/c2/c2force.md "Frame alignment"): tiny has no 8-byte local, dbl is aligned by c2 itself;
// `pad`: two's arguments, return address and saved registers come to 20 bytes (one slot more), one's to 16 (none);
// `pad+callee`: pops keeps an `add esp, 12` after each call, where stock c2 clears the stack once for both;
// `conv g align`: nest calls g while 4 bytes of another call's arguments are on the stack (`push ecx` / `pop ecx` around it)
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
__declspec(noinline) int two(int *p, int *q)
{
    int r = g(p, q);
    return r + p[0] * q[1];
}
__declspec(noinline) int one(int *p, int k)
{
    int r = g(p, p);
    return r + p[k];
}
__declspec(noinline) void add(int *p, int *q, int n) { while (n--) p[n] += q[n]; }
__declspec(noinline) int pops(int *p, int *q)
{
    add(p, q, 3);
    add(q, p, 2);
    return p[0] ^ q[1];
}
__declspec(noinline) int pick(int *p, int k, int d) { return p[k & 1] - d; }
__declspec(noinline) int nest(int *p, int *q) { return pick(q, g(p, q), 5) + p[1]; }
int main(int c, char **v)
{
    double d[5] = { 1.5, 2.25, 3, 0.5, 7 };
    int a[4] = { 3, c, 5, 7 }, b[4] = { 2, 9, c + 4, 1 };
    printf("%d %d %.6f %d %d\n", tiny(c, 7), tiny(-3, c + 40), dbl(d, 5), two(a, b), one(b, c));
    printf("%d %d\n", pops(a, b), a[2]);
    printf("%d\n", nest(a, b));
    return 0;
}
