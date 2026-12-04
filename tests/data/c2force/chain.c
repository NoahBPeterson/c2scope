/* c2force `swap` on an address chain (docs/c2/c2force.md "Operand swaps"): `g->tab[k].f` is one OPADD of three
 * operands (the table pointer loaded from g, k * sizeof(T), the field's offset), the load sorted first */
struct T { int pad[10]; int a, b, c; };
struct G { char x[100]; struct T *tab; };
struct G *g;
int out[3];

void load2(int i)
{
    int k = i * 3;
    out[0] = g->tab[k].a;
    out[1] = g->tab[k].b;
}

/* the same chain with the product sorted first (k * sizeof(T) before the load): swapped, the field's offset is lost
 * on 13.10.3052 (`[eax+edx]` for `[eax+edx+40]`), a known limit the --run check (and a byte match) catches */
void load3(int i)
{
    out[0] = g->tab[i].a;
    out[1] = g->tab[i].b;
    out[2] = g->tab[i].c;
}
