struct Act { int a, b, c, d, e, f, g, h; void *p;
  Act(int x, int y) : a(x), b(y), c(x+y), d(x*y), e(x-y), f(x^y), g(x|y), h(x&y), p(0) {
    if (x > y) c = d; else e = f; if (g > h) b = a * 3 + c; else h = g - e; if (a & 1) p = &a; if (b > c) d = e * 5 + f; else g = h + a * 9; if (c > e) f = g ^ (h << 2); else a = b - d * 3; if (e > a) p = &h; } };
void Push(Act *);
void Run(int n, int m) {
    Act a0(n, m); Push(&a0);
    for (int i = 0; i < n; ++i) { Act a1(i, m); Push(&a1); }
    if (n > m) { Act a2(m, n); Push(&a2); }
}
__forceinline int Sq(int x) { return x * x; }
int Later(int);
int Use(int q) { return Sq(q) + Later(q); }
int Later(int z) { return z * 7 + 1; }
