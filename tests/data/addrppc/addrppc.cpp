// tests/data/addrppc (addrwhy.py, docs/c2/symkeys.md 14.4): Xbox 360 indexed (X-form) loads and stores; rA is the
// first operand of the folded add's pass-2 sort (f1: integer, byte, float and a 3-operand chain; g: VMX128)
#include <vectorintrinsics.h>
struct Arr { int* data; unsigned count; };
struct Holder { char pad[16]; Arr* arr; };
void use(int);
int f1(Holder* h, unsigned short i, char* p, int j, int k, float* fp, int m)
{
    int r = h->arr->data[i];
    use(r);
    char c = p[j + k];
    use(c);
    char d = p[j];
    float x = fp[m];
    p[k] = d;
    return d + r + (int)x;
}
struct S { int a; int b[8]; };
__vector4 g(__vector4* v, int i, int j, S* s, char* base, unsigned short* idx)
{
    __vector4 a = v[i];
    __vector4 b = v[j + 1];
    __vector4 c = *(__vector4*)(base + i);
    s[i].b[j] = 5;
    int t = base[idx[j]];
    v[t] = __vaddfp(a, b);
    return __vaddfp(a, c);
}
int f3(int j, int k, char* p)
{
    return p[j + k];
}
