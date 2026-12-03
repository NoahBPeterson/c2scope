/* c2force run-time check for riscify.c: the forced build must print what the unforced one prints */
#include <stdio.h>
int rsp(int *p, int *q, int i, int b);
static int acc;
int ext(int x) { acc = acc * 13 + x; printf("ext %d %d\n", x, acc); return x * 5 - 2; }

int main(void)
{
    int p[8], q[4] = {3, -9, 27, 81}, i, k;
    for (i = 0; i < 8; i++)
        p[i] = i * 0x101;
    for (k = 0; k < 6; k++) {
        printf("rsp %d\n", rsp(p, q, k, 0x30 << k));
        for (i = 0; i < 8; i++)
            printf("p %d %d\n", i, p[i]);
    }
    return 0;
}
