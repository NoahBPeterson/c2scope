extern "C" {
int g(int); int h(int, int); extern int v1, v2, v3, v4;
int tj(int a, int b)
{
    switch (a) {
    case 1: v3 = g(b); v1 = b + 1; v2 = a ^ b; break;
    case 2: v3 = h(b, 2); v1 = b + 1; v2 = a ^ b; break;
    case 3: g(a + b); v4 = 9; v2 = 1; break;
    case 4: h(a, b); v4 = 9; v2 = 1; break;
    }
    if (v1 > 3) g(7);
    return v1 * 3;
}
int ce(int *p, int a, int b)
{
    v1 = p[a * 12 + b]; g(a);
    v2 = p[a * 12 + b] + 1;
    return (a * 12 + b) * v2;
}
int ad(int a, int b)
{
    v1 = a & b; v2 = (b + 9) ^ a;
    return v1;
}
}
extern "C" {
int cs(int a, int b) { int x = a * b + 3; g(x); if (x > 5) g(a * b); return a * b; }
int un(int a, int n)
{
    int i, s = 0; int *q = &v3;
    for (i = 0; i < n; i++) { s += h((int)q, 100000); g((int)q); s ^= h(a, 100000); g((int)(q + 1)); }
    return s;
}
}
