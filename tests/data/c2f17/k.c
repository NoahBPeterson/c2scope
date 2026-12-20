/* constants in registers (docs/c2/c2force.md "cl 17.00", recalc): under /O1 c2 keeps 0x54d of `kc` in a register only
 * where NColor's size test lets it, and the zero of `kz` in a register for the word compare; `recalc kc k1357 off`
 * keeps the constant's register, `recalc kc k1357 on` rebuilds it at each use; in `kd` 0x5bb's register (ecx) is lost
 * at the call, and the second size test (step 7: the reloads cost more than the uses gain) rebuilds it, `recalc kd
 * k1467 off` keeps it; `kz`'s zero is in a register for the word compare, `spill kz k0` takes it away */
#include <stdio.h>
struct T { int op; int z; struct T *next; unsigned short w; };
__declspec(noinline) int kc(struct T *t, struct T *p)
{
    int n = 0;
    if (t->op == 0x54d || (t->op > 0x5bb && t->op < 0x71d)) return 1;
    for (; p; p = p->next) {
        if (p->z == 0 && (p->op == 0x54d || (p->op > 0x5bb && p->op < 0x71d))) n++;
        else if (p->op == 0x597) n += 2;
    }
    return n;
}
__declspec(noinline) int h(struct T *p) { return p->z + 1; }
__declspec(noinline) int kd(struct T *t, struct T *p)
{
    int n = 0;
    if (t->op == 0x54d || (t->op > 0x5bb && t->op < 0x71d)) return 1;
    for (; p; p = p->next) {
        if (p->z == 0 && (p->op == 0x54d || (p->op > 0x5bb && p->op < 0x71d))) n += h(p);
        else if (p->op == 0x597) n += 2;
    }
    return n;
}
__declspec(noinline) int kz(struct T *p)
{
    int n = 0, s = 0;
    for (; p; p = p->next) {
        if (p->w == 0) n++;
        if (p->z != 0) s += p->op;
        if (p->next && p->next->w == 0) s--;
    }
    return n * 100 + s;
}
int main(int c, char **v)
{
    struct T a[4] = { { 0x54d, 0, a + 1, 0 }, { 0x600, 0, a + 2, 3 }, { 0x597, c, a + 3, 0 }, { 7, 0, 0, 1 } };
    printf("%d %d %d %d\n", kc(a + 3, a), kc(a, a), kd(a + 3, a), kz(a));
    return 0;
}
