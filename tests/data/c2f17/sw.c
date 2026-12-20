/* shrink-wrapping (docs/c2/c2force.md "Shrink-wrapping"): c2 saves esi and ebp of `early` only after its early return
 * (and ebx in the entry block after its first instructions); `shrinkwrap early off` saves them all at the entry */
#include <stdio.h>
__declspec(noinline) int g(int x) { return x * 3 + 1; }
__declspec(noinline) int early(int *p, int n)
{
    int i, s = 0;
    if (!p) return -1;
    for (i = 0; i < n; i++) s += g(p[i]) ^ i;
    return s;
}
int main(int c, char **v)
{
    int a[5] = { 3, c, 5, 7, 11 };
    printf("%d %d\n", early(a, 5), early(c > 5 ? a : 0, 3));
    return 0;
}
