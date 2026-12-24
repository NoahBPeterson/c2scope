// what a whole-program link does to parameters and frames, forced in a plain compile (docs/c2/c2force.md):
// `conv ord params`: ord's 8-byte parameters go behind its ints, in ord and in every call to it;
// `conv many dead=10,11`: many never reads its last two arguments, and callers drop them (two-digit numbers);
// `frame loc align pad+untrained`: loc's unused slot lies below its locals, with plain `pad` above them
#include <stdio.h>
struct P { int a, b; };
__declspec(noinline) int ord(P p, int k, P q, int n) { return p.a * 3 + p.b * 5 + k * 7 + q.a * 11 + q.b * 13 + n * 17; }
__declspec(noinline) int ordc(int x, int y)
{
    P p, q;
    p.a = x; p.b = y + 1; q.a = x ^ y; q.b = x - y;
    return ord(p, x + 5, q, y * 9) + 1;
}
__declspec(noinline) int many(int a, int b, int c, int d, int e, int f, int g, int h, int i, int j, int, int)
{
    return a + b * 2 + c * 3 + d * 5 + e * 7 + f * 11 + g * 13 + h * 17 + i * 19 + j * 23;
}
__declspec(noinline) int manyc(int x, int y) { return many(x, y, x + 1, y + 2, 5, 6, x - 7, 8, 9, y - 10, x * 11, y * 12) ^ 3; }
__declspec(noinline) void put(P *p, int x) { p->a = x * 3; p->b = x ^ 21; }
__declspec(noinline) int loc(int x, int y, int z)
{
    P p, q;
    put(&p, x + z);
    put(&q, y);
    return p.a * q.b - p.b * q.a;
}
int main(int c, char **)
{
    printf("%d %d %d %d\n", ordc(c, 40), ordc(-9, c), manyc(c, 7), manyc(100, c));
    printf("%d %d\n", loc(c, 12, 3), loc(77, c, -c));
    return 0;
}
