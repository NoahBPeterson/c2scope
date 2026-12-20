/* one program with its own main: a head merge and a cross-jumped assignment (sk), a block moved to its only jump (fi),
   blocks that end in a call that does not return (nr) */
#include <stdio.h>
#include <stdlib.h>
extern "C" {
struct Nd { Nd *next; void *data; };
static unsigned H = 3; int g1, g2, g3, g5; int g4 = 11, g6 = 23;
__declspec(noinline) void h(int x) { H = H * 31 + x + g1 + g2 * 3 + g3 * 5 + g5 * 7; }
__declspec(noinline) int fi(Nd *head, void *key, void **out)
{
    Nd *found = 0;
    Nd *p = head;
    if (p) {
        do {
            if (p->data == key) { found = p; break; }
            p = p->next;
        } while (p);
    }
    if (found) { *out = found->data; return 1; }
    return 0;
}
__declspec(noinline) int sk(int x)
{
    int r;
    if (x > 2) {
        g1 = x;
        g2 = 9;
    } else {
        g3 = x;
        g2 = 9;
    }
    if (x > 4) {
        g5 = 5;
        h(1);
    } else {
        g5 = 5;
        h(2);
    }
    if (x == 3)
        r = g4;
    else
        r = g6;
    return r;
}
__declspec(noreturn) __declspec(noinline) void die(int c) { printf("die %d\n", c); exit(c); }
__declspec(noinline) int nr(int x)
{
    if (x > 1000)
        die(x);
    g1 += x;
    if (x < -1000)
        die(-x);
    return g1 * 3 + x;
}
}
int main()
{
    Nd n[4]; int i, d[5]; void *o = 0;
    for (i = 0; i < 4; i++) { n[i].next = i < 3 ? &n[i + 1] : 0; n[i].data = &d[i]; }
    for (i = -2; i < 14; i++) H = H * 31 + sk(i);
    for (i = 0; i < 5; i++) { int r = fi(n, &d[i], &o); H = H * 31 + r + (int)((int *)o - d); }
    H = H * 31 + fi(0, d, &o);
    for (i = -3; i < 4; i++) H = H * 31 + nr(i);
    printf("%u\n", H);
    return 0;
}
