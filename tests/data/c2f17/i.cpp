#include <stdio.h>
static unsigned H = 17;
extern "C" {
__declspec(noinline) int g(int x) { H = H * 31 + x; return (x & 7) + 1; }
/* too big for c2 to inline at /O2 by itself; one call with side effects per statement: their order is C's, not c2's */
static int big(int a, int b)
{
    int i, s = 0, t;
    for (i = 0; i < a; i++) { t = g(i); s += t * b; if (s > 900) { t = g(s); s -= t; } else s ^= i * 3; t = g(s + b); s += t & g(b - i); }
    for (i = b; i > 0; i--) { t = g(i); s -= t * a; if (s < 0) { t = g(s); s += t * 5; } t = g(s * 7); t |= g(i * i); s ^= t; s += g(a); s -= g(b); }
    g(s); g(s + 1); g(s + 2); g(s * 3); g(s ^ 9); g(s - a); g(s - b); g(a * b);
    return s;
}
int ca(int a, int b) { int x = big(a, b); return x + big(b, a + 1) * 3; }
int cp(int a, int *p)              /* a pointer and a product used again after a call */
{
    int k = a * 12 + 5, t = p[k & 15];
    g(k); H += p[k & 15] * t;
    { int x = g(a * 12 + 5); t = x + k * t; }
    return t + p[(a * 12 + 5) & 15];
}
int hp(int a, int b, int *p)       /* more values live across the calls than callee-saved registers: some are spilled */
{
    int c = a + b, d = a - b, e = a * 3, f = b * 5, h = a ^ b, j = a | b, k = a & b, l = a * b, i, t, s = 0;
    for (i = 0; i < 6; i++) {
        t = g(c + i); s += t * d; t = g(e + s); s ^= t + f; t = g(h); s += t * j + p[i];
        c += k; d ^= l; e += s & 3; f -= d & 7; h += t; j ^= e; k += i; l -= c & 1;
    }
    return s + c + d + e + f + h + j + k + l;
}
}
int main()
{
    int p[16], a, b;
    for (a = 0; a < 16; a++) p[a] = a * 7 % 11;
    for (a = 0; a < 6; a++) for (b = 0; b < 6; b++) { int x = ca(a, b), y = cp(a * b, p), z = hp(a, b, p); H = H * 31 + x + y + z; }
    printf("%u\n", H);
    return 0;
}
