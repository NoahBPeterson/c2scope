extern "C" {
void use(int *p, int n); int g(int); void usec(char *p); int two(int a, int unused);
int fr(int a, int b)               /* x, y and z can share a slot (private to their blocks); u and v cannot */
{
    int u[4], v[4]; int r = 0;
    if (a > 2) { volatile int x[6]; x[0] = a; x[5] = b; g(a); x[3] = a * b; r += x[3] + x[b & 3 ? 5 : 0]; }
    else { volatile int y[6]; y[0] = b; y[5] = a; g(b); y[2] = a - b; r ^= y[2] + y[b & 3 ? 5 : 0]; }
    if (b > 4) { volatile int z[5]; z[0] = r; z[4] = a; g(r); r += z[4] * 3 + z[0]; }
    u[0] = a; u[3] = r; v[0] = b; v[3] = a; use(u, 4); use(v, 4);
    return r + u[1] + v[2];
}
int sh(int n)                      /* blocks whose arrays share slots: colour membership */
{
    int r = n;
    { int a[5]; use(a, 5); { int b[5]; use(b, 5); use(a, 5); use(b, 5); } }
    { int c[5]; use(c, 5); use(c, 5); }
    { int d[5]; use(d, 5); }
    return r;
}
int oc(int n)                      /* a one-byte colour (cwidth) */
{
    char c1; int i[1];
    usec(&c1); use(i, 1);
    return c1 * 3 + i[0] + n;
}
int cv(int a, int b)               /* two never reads its second argument (conv dead=) */
{
    int r = two(a, b * 7 + a);
    return r + two(b, a - b);
}
}
