// Operand hashes of OptLeftWeightTree's sort on cl 14.00.6251 (Xbox 360), docs/c2/symkeys.md 14.5.
// callwrap: two virtual slot-0 call results whose objects have keys 254 (a) and 250 (b). The call result's hash is
// (hn<<8) + 8 + 2*hn + 0x8B mod 2^16 (hn = 32*key for keys < 2048): key 254 wraps to h0013, key 250 is h7f13, so
// b->F() is called first although a has the larger key.
// i_loop / f_named: memory leaves [base+d]: fold(d) + 8 + (hash(base) << 8) mod 2^16; a value-numbering temporary's
// hash is 64*key, so only key & 3 is left (h0008 / h4008 / h8008 / hc008).
struct A {
    virtual int F();
    int f;
};
A* GetA(int k);

#define Z1(n) int n = 1;
#define Z10(n) Z1(n##0) Z1(n##1) Z1(n##2) Z1(n##3) Z1(n##4) Z1(n##5) Z1(n##6) Z1(n##7) Z1(n##8) Z1(n##9)
#define Z50(n) Z10(n##0) Z10(n##1) Z10(n##2) Z10(n##3) Z10(n##4)

int callwrap(void)
{
    Z50(za) Z50(zb) Z50(zc) Z1(zd0) Z1(zd1) Z1(zd2)     // 153 dead initialised locals: one key each
    A* b = GetA(0);
    Z1(ze0) Z1(ze1) Z1(ze2)
    A* a = GetA(1);
    return a->F() + b->F();
}

int i_loop(const int* a, const int* b, int n)
{
    int s = 0;
    for (int k = 0; k < n; ++k)
        s += a[k] + b[k];
    return s;
}

struct V { float x, y, z, w; };
float f_named(V* p, V* q) { return p->x * q->x + p->y * q->z; }
