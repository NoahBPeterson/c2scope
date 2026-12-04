/* c2force run-time check for chain.c: the forced build must print what the unforced one prints */
#include <stdio.h>
struct T { int pad[10]; int a, b, c; };
struct G { char x[100]; struct T *tab; };
extern struct G *g;
extern int out[3];
void load2(int i);
void load3(int i);

int main(void)
{
    static struct T t[12];
    static struct G gg;
    int i, k;
    for (i = 0; i < 12; i++)
        for (k = 0; k < 13; k++)
            ((int *)&t[i])[k] = i * 100 + k;
    gg.tab = t;
    g = &gg;
    for (i = 0; i < 4; i++) {
        load2(i);
        printf("%d %d %d\n", i, out[0], out[1]);
        load3(i);
        printf("%d %d %d %d\n", i, out[0], out[1], out[2]);
    }
    return 0;
}
