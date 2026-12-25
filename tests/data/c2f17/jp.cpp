extern "C" int printf(const char *, ...);
extern "C" {
int g(int);
int sp(int a)                      /* a sparse switch: `cmp; jg; je` in its compare tree */
{
    switch (a) {
    case 100: return g(1);
    case 270: return g(2) + 3;
    case 382: return g(5) * 7;
    case 1000: return g(a) - 1;
    case 5000: return g(a + 9);
    case 9000: return g(4) ^ a;
    }
    return a;
}
}
/* x64: `jp; jne` to one label, which can both be taken */
extern "C" int fl(double a, double b) { if (a > b) return g(1); if (a == b) return g(2) + 3; return g(3) * 5; }
int g(int x) { static int n; printf("%d ", x); return x * 3 + ++n; }
int main()
{
    static const int a[] = { -5, 0, 99, 100, 101, 270, 271, 381, 382, 383, 1000, 1001, 4999, 5000, 8999, 9000, 9001 };
    double z = 0, d[] = { 1, 2, 2, z / z };
    int i;
    for (i = 0; i < sizeof a / sizeof *a; i++) printf("%d\n", sp(a[i]));
    for (i = 0; i < 16; i++) printf("%d\n", fl(d[i & 3], d[i >> 2]));
    return 0;
}
