// Orders a key edit fixes and breaks on cl 14.00.6251 (Xbox 360), docs/c2/symkeys.md 14.6 and 14.7. Slot-0 call results
// hash (hn<<8) + 8 + 2*hn + 0x8B mod 2^16: from key 127 on the sum wraps when key mod 8 is 7, from 254 on also at 6.
// two (c, d, b, a have keys 131, 135, 251, 255): /DFIXED is the "original", four more locals before b: a and b change order there. The same four before c change
// a and b too, but also c and d.  minus, split: orders no commutative sort decides.  big: object keys above 2048.
// named: /DFIXED keeps the repeated load p->m in a local with two definitions.
struct A {
    virtual int F();
    virtual int G();
    int f;
};
A* GetA(int k);
extern int g_r;

#define Z1(n) int n = 1;
#define Z10(n) Z1(n##0) Z1(n##1) Z1(n##2) Z1(n##3) Z1(n##4) Z1(n##5) Z1(n##6) Z1(n##7) Z1(n##8) Z1(n##9)
#define Z50(n) Z10(n##0) Z10(n##1) Z10(n##2) Z10(n##3) Z10(n##4)
#define Z500(n) Z50(n##0) Z50(n##1) Z50(n##2) Z50(n##3) Z50(n##4) Z50(n##5) Z50(n##6) Z50(n##7) Z50(n##8) Z50(n##9)

int two(void)
{
    Z10(za) Z10(zb) Z10(zc) Z1(zx0) Z1(zx1) Z1(zx2) Z1(zx3)
    A* c = GetA(2);
    Z1(zd0) Z1(zd1) Z1(zd2)
    A* d = GetA(3);
    Z50(ze) Z50(zf) Z10(zg) Z1(zi0) Z1(zi1) Z1(zi2) Z1(zi3) Z1(zi4)
#ifdef FIXED
    Z1(zj0) Z1(zj1) Z1(zj2) Z1(zj3)
#endif
    A* b = GetA(0);
    Z1(zk0) Z1(zk1) Z1(zk2)
    A* a = GetA(1);
    g_r = c->F() + d->F();
    return a->F() + b->F();
}

int minus(void)
{
    A* a = GetA(0);
    A* b = GetA(1);
    return a->F() - b->F();
}

int split(void)
{
    A* a = GetA(0);
    A* b = GetA(1);
    return (a->F() + 3) / (b->F() + 3);
}

int big(void)
{
    Z500(ya) Z500(yb) Z500(yc) Z500(yd)
    A* b = GetA(0);
    Z50(ye) Z50(yf)
    A* a = GetA(1);
    return a->F() + b->G();
}

struct P { int m; };
int named(P* p, int u, int v)
{
    int a = u * 3;
#ifdef FIXED
    int m = 0;
#endif
    int b = v * 5;
#ifdef FIXED
    m = p->m;
    int r = (m + a) ^ (m * b);
    g_r = r;
    m = p->m;
    return r + (m & a);
#else
    int r = (p->m + a) ^ (p->m * b);
    g_r = r;
    return r + (p->m & a);
#endif
}
