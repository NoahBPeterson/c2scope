/* recomputing a value at a reload (docs/c2/c2force.md "cl 17.00", recalcload): x = d*4+3 is not kept over the calls;
 * c2 rebuilds it from d at each use (lea edx, [ebp*4+3]: NColLoadCanBeRecalcd allows it), `recalcload rl x off`
 * reloads it from its home instead; a load whose source has no register there is refused `on` with that reason */
#include <stdio.h>
__declspec(noinline) void use(int *a, int i, int v) { a[i & 7] += v; }
__declspec(noinline) int rl(int *p, int d0, int n0)
{
    int *a = p + 1, d = d0 ^ 5, n = n0 * 3, i, x = d * 4 + 3, s = 0, t = d0 + n0;
    for (i = 0; i < n; i++) {
        use(a, i, x);
        use(a, i + t, d);
        s += a[i & 7] ^ x;
        use(a, s, x + t);
        t += d;
    }
    return s + x + t + d;
}
int main(int c, char **v)
{
    int a[9] = { 1, 2, 3, 4, 5, 6, 7, c, 9 };
    printf("%d\n", rl(a, c + 2, 3));
    return 0;
}
