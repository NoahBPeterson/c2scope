/* c2force `frame FUNC align on|off|pad` on cl 14.00 / 15.00 (docs/c2/c2force.md "Frame alignment"): `pad`, the frame
 * rounded up so that arguments + return address + saved registers + locals come to a multiple of 8; `on` / `off`, the
 * double-aligned frame (push ebp / mov ebp, esp / and esp, -8) */
__declspec(noinline) int g(int *p, int *q) { return p[1] * 3 + q[2]; }
__declspec(noinline) void h(double *a, double *b) { *a += *b / 8; }

/* 8 bytes of arguments + the return address, no save at /O2: 12, one slot more (push ecx / pop ecx) */
__declspec(noinline) int one(int *p, int k)
{
    int r = g(p, p);
    return r + p[k];
}

/* the same + esi saved: 16, nothing to add */
__declspec(noinline) int two(int *p, int *q)
{
    int r = g(p, q);
    return r + p[0] * q[1];
}

/* c2 gives it `and esp, -8` by itself at /O2; padded, the frame is not aligned at run time */
__declspec(noinline) double dbl(double *p, int n)
{
    double a = 0, b = 1; int i;
    for (i = 0; i < n; i++) { a += p[i]; b *= p[i]; h(&a, &b); }
    return a + b;
}

/* no call and no 8-byte data: c2 never pads it */
__declspec(noinline) int leaf(int a, int b)
{
    return a * b + 3;
}

/* a local aligned to 16: the frame is aligned at run time whatever the entry alignment */
struct __declspec(align(16)) v4 { int x[4]; };
__declspec(noinline) int al16(int *p)
{
    struct v4 v; int i;
    for (i = 0; i < 4; i++) v.x[i] = p[i] * 2;
    return g(v.x, p);
}

/* no 8-byte local, a frame of int arrays: c2 does not align it; `on` gives it `and esp, -8` */
__declspec(noinline) int tiny(int a, int b)
{
    int x[4], y[4], i, s = 0;
    for (i = 0; i < 4; i++) { x[i] = a + i; y[i] = b * i; }
    s = g(x, y);
    for (i = 0; i < 4; i++) s += x[i] ^ y[i];
    return s + g(y, x);
}
