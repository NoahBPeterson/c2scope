#include <stdio.h>
struct D { int a, b; unsigned c; };
void ds_dies(struct D *, int);
int ds_live(struct D *, int);
void ds_temps(struct D *, int);
void ds_mask(struct D *, int);
int ds_none(int);
static int calls;
int ds_g(int n) { calls++; return n * 1103515245 + 12345 + calls; }
int main(void)
{
    int i;
    for (i = -3; i < 40; i += 7) {
        struct D d = { 1, 2, 0x12345678 };
        int r;
        ds_dies(&d, i);
        printf("%d %d %x\n", d.a, d.b, d.c);
        r = ds_live(&d, i);
        printf("%d %d %d\n", d.a, d.b, r);
        ds_temps(&d, i);
        printf("%x\n", d.c);
        ds_mask(&d, i);
        printf("%x %d %d\n", d.c, ds_none(i), calls);
    }
    return 0;
}
