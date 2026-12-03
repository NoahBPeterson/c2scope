// c2force x64 run-time check for partial64.cpp: the forced build must print what the unforced one prints
#include <stdio.h>

extern "C" {
int pc2(int *p, int n);
static int acc;
int g(int x) { acc = acc * 7 + x; printf("g %d %d\n", x, acc); return x * 3 - 4; }
}

int main()
{
    int p[16], i, k;
    for (k = 0; k < 5; k++) {
        for (i = 0; i < 16; i++)
            p[i] = i * 11 - k;
        printf("pc2 %d\n", pc2(p, 5 + k));
        for (i = 0; i < 6; i++)
            printf("p %d %d\n", i, p[i]);
    }
    return 0;
}
