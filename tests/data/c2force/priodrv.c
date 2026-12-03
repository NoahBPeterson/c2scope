/* c2force run-time check for prio.c: the forced build must print what the unforced one prints */
#include <stdio.h>
int f(int a, int b, int c);
double fx(double a, double b, int c, double *o);
static int acc;
int __stdcall g(int x) { acc = acc * 31 + x; printf("g %d %d\n", x, acc); return x * 3 + 1; }
int __stdcall h(int x) { acc = acc * 17 - x; printf("h %d %d\n", x, acc); return x - 7; }

int main(void)
{
    double o[9];
    int i, k;
    for (k = 0; k < 4; k++) {
        printf("f %d\n", f(k * 5 - 3, 11 - k, k & 1));
        for (i = 0; i < 9; i++)
            o[i] = -1.0;
        printf("fx %.17g\n", fx(0.25 + k, 1.5 - k * 0.75, k & 1, o));
        for (i = 0; i < 9; i++)
            printf("o %d %.17g\n", i, o[i]);
    }
    return 0;
}
