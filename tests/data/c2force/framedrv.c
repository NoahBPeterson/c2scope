/* c2force run-time check for frame.c: the forced build must print what the unforced one prints */
#include <stdio.h>
int one(int *p, int k);
int two(int *p, int *q);
double dbl(double *p, int n);
int leaf(int a, int b);
int al16(int *p);
int tiny(int a, int b);

int main(void)
{
    double d[5] = { 1.5, 2.25, 3, 0.5, 7 };
    int a[4] = { 3, 4, 5, 7 }, b[4] = { 2, 9, 6, 1 }, k;
    for (k = 0; k < 4; k++)
        printf("%d %d %.6f %d %d %d\n", one(a, k), two(a, b), dbl(d, k + 1), leaf(k, 7), al16(b), tiny(k, 7 - k));
    return 0;
}
