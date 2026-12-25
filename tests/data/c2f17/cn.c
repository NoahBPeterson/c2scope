/* profile counts on switches, inlined helpers and loops (docs/c2/c2force.md "Profile counts", tests/probes/counts17.py) */
#include <stdio.h>
__declspec(noinline) int sw(int x, int *err) {   /* a jump table: c2's range check, then the table */
    int r;
    switch (x) {
    case 0: r = 11; break;
    case 1: r = x * 7; break;
    case 2: r = 5; *err += 1; break;
    case 3: r = x ^ 0x33; break;
    case 4: r = 91; break;
    case 5: r = x + 100; break;
    case 6: r = 7; *err += 2; break;
    case 7: r = x * x; break;
    case 8: r = 1234; break;
    case 9: r = x - 50; break;
    default: r = -1; printf("default %d\n", x); break;
    }
    return r;
}
static __forceinline int clampsum(const int *p, int n, int lim) {   /* an inlined helper: a loop and a branch */
    int i, s = 0;
    for (i = 0; i < n; i++) {
        if (p[i] > lim) s += lim;
        else s += p[i];
    }
    return s;
}
static int twice(int v) {   /* an ordinary inline candidate: the inliner asks for its profile (PogoLocateFunction) */
    if (v < 0) return -v;
    return v + v;
}
__declspec(noinline) int onceh(const int *p, int n) {   /* compiled before useh: one copy of the helper useh has two of */
    return clampsum(p, n, 9) ^ n;
}
__declspec(noinline) int useh(const int *p, int n, int k) {
    int a = clampsum(p, n, 40), b = 0;
    if (k & 1) b = clampsum(p + 1, n - 1, k);
    else b = twice(k);
    return a * 3 + b;
}
__declspec(noinline) int usetw(int k, int *err) {   /* only an ordinary inline candidate (no helper context) */
    int r = twice(k - 3);
    if (r > 50) { *err += 1; r -= 50; }
    return r + twice(k);
}
__declspec(noinline) int wsum(const int *p, int n) {   /* a while loop: rotated (a guard, a bottom test) with a profile
                                                        * only when its test's record says the instrumented build was */
    int t = 0;
    while (n > 0) { t += p[n]; n--; }
    return t;
}
__declspec(noinline) void zfill(int *p, int n) {   /* a zero fill: rep stosd once rotated (LoptBlockMoveInit) */
    int i;
    for (i = 0; i < n; i++) p[i] = 0;
}
static int add3(int v) { return v + 3; }
static int sub3(int v) { return v - 3; }
static __forceinline int halfsum(int a, int b, int d) {   /* an inlined helper with a value probe: a division */
    return (a + b) / 2 + a / d;
}
static __forceinline int apply(int (*op)(int), int v) {   /* one with an indirect call (a value probe too) */
    return op(v) * 2;
}
__declspec(noinline) int usediv(int a, int b, int d) {   /* the copies' value tables (point 11) */
    int r = halfsum(a, b, d);
    if (r > 40) r -= 7;
    return r;
}
__declspec(noinline) int usecall(int k, int v) {
    int r = apply(k & 1 ? add3 : sub3, v);
    if (r > 40) r -= 7;
    return r;
}
__declspec(noinline) int sw5(int x, int *err) {   /* a jump table from case 5: its counts are keyed from 0 */
    int r;
    switch (x) {
    case 5: r = 11; break;
    case 6: r = x * 7; break;
    case 7: r = 5; *err += 1; break;
    case 8: r = x ^ 0x33; break;
    case 9: r = 91; break;
    case 10: r = x + 100; break;
    case 11: r = 7; *err += 2; break;
    case 12: r = x * x; break;
    default: r = -1; break;
    }
    return r;
}
int main(int c, char **v) {
    int a[64], z[64], i, e = 0, s = 0;
    for (i = 0; i < 64; i++) a[i] = (i * 37) & 63;
    for (i = 0; i < c * 40; i++) s += sw(i % 13, &e) + useh(a, 64, i) + usetw(i, &e);
    for (i = 0; i < 64; i++) z[i] = i;
    zfill(z, c * 9);
    for (i = 0; i < 64; i++) s += usediv(i * 7, i, (i & 7) + 1) + usecall(i, i * 3);
    for (i = 0; i < c * 40; i++) s += sw5(i % 15, &e);
    for (i = 0; i < 64; i++) s += z[i] + wsum(a, (i * c) & 63);
    s += onceh(a, c * 9);
    printf("%d %d\n", s, e); return 0;
}
