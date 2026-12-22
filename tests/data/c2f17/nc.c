/* c2force17: `speed F on ncolor=off` (docs/c2/c2force.md "Speed"), the load of o->sym->reg compared three times (in3)
 * and four times (in4). NColor folds a load into its compares when the load's cost is not below what its uses gain from
 * a register: for speed 1 against 1 a use (both stay in a register), for size 3 bytes against 1 a use: in3 is folded,
 * in4 is not. `mov ecx, 9` stays under ncolor=off (for size the whole function has push 9 / pop ecx). */
#include <stdio.h>
struct sym { int pad[8]; unsigned reg; };
struct opr { struct opr *next; struct sym *sym; };
int seen;
__declspec(noinline) int __fastcall use(int k) { return seen += k; }
__declspec(noinline) int __fastcall in3(struct opr *o)
{
    if (o->sym->reg <= 0x7f || (o->sym->reg >= 0x90 && o->sym->reg <= 0x15f))
        return use(9);
    return 3;
}
__declspec(noinline) int __fastcall in4(struct opr *o)
{
    if ((o->sym->reg >= 0x70 && o->sym->reg <= 0x7f) || (o->sym->reg >= 0x90 && o->sym->reg <= 0x15f))
        return use(9);
    return 3;
}
int main(void)
{
    struct sym s = {0};
    struct opr o = {0};
    int i, n = 0;
    o.sym = &s;
    for (i = 0; i < 0x200; i++) { s.reg = i; n = n * 3 + in3(&o) + in4(&o); }
    printf("%d %d\n", n, seen);
    return 0;
}
