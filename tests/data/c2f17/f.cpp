extern "C" {
int g(int); int h(int, int); double fd(double); extern int v1, v2, v3; extern double d1, d2, d3;
int tm(int a, int b)               /* two arms that end alike: tail merge */
{
    if (a > b) { v3 = a * 5; v1 = b + 1; v2 = a ^ b; g(a); }
    else       { v3 = h(b, 2); v1 = b + 1; v2 = a ^ b; g(a); }
    return v1;
}
int cm(int a, int *p, int n)       /* a loop with a jump to a small return block: code motion */
{
    int i, s = 0;
    for (i = 0; i < n; i++) {
        if (p[i] == a) { s += g(i); continue; }
        if (p[i] < 0) break;
        s ^= p[i];
    }
    while (s > 100) s -= g(s);
    return s;
}
int sw(int a, int b, int c)        /* commutative operands, a common expression */
{
    int x = g(a) + b * c, y = (a ^ b) & (c | 5);
    v1 = a * b + 7; v2 = a * b + c;
    return x * y + (a + b + c);
}
int rc(int a, int n)               /* a constant and an address worth keeping or recomputing */
{
    int k = 1000003, i, s = 0;
    for (i = 0; i < n; i++) { g(k); s += h(k, i); g(k + a); }
    return s + k;
}
double fp(double a, double b, int n)
{
    double s = a * b, t = a - b; int i;
    for (i = 0; i < n; i++) { s = s * a + t; t = t * b + d1; }
    d2 = t; d3 = fd(s);
    return s * t + a;
}
}
static int sq(int x) { return x * x + g(x); }
/* (one call with side effects per statement: which of two in an expression runs first is c2's choice) */
static int tw(int x) { int r = sq(x); return r + sq(x + 1); }
extern "C" int in(int a, int b) { int r = tw(a); return r - sq(b); }
