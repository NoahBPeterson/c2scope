/* c2force run-time check for opt.c: the forced build must print what the unforced one prints */
#include <stdio.h>
int cse(int a, int b, int c);
int copy(int *p, int n);

int main(void)
{
    int a, p[2];
    for (a = -3; a <= 6; a++) {
        printf("cse %d -> %d\n", a, cse(a, a + 2, a == 0 ? 1 : a));
        printf("copy %d -> %d %d %d\n", a, copy(p, a), p[0], p[1]);
    }
    return 0;
}
