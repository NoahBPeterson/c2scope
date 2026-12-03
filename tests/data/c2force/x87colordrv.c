/* c2force run-time check for x87color.c: the forced build must print what the unforced one prints (%.17g: every bit) */
#include <stdio.h>
void press(const double *p);
void across(const double *p);
void rowk(const double *m, double *o, double s);
extern double gq[16];
void fsink(double a, int b) { printf("fsink %.17g %d\n", a, b); }

int main(void)
{
    double d[20], o[3];
    int i, k;
    for (i = 0; i < 20; i++)
        d[i] = 1.0 / (i + 1.5) - (i & 3) * 0.375 + (i % 5 == 2 ? 1e9 : 0.0);
    for (k = 0; k < 3; k++) {
        press(d + k);
        across(d + k);
        rowk(d, o, 0.75 + k);
        for (i = 0; i < 5; i++)
            printf("gq %d %.17g\n", i, gq[i]);
        for (i = 0; i < 3; i++)
            printf("o %d %.17g\n", i, o[i]);
        d[k] *= -3.5;
        d[k + 7] += 0.125;
    }
    return 0;
}
