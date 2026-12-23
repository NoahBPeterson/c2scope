/* c2force `dest FUNC K N` (docs/c2/c2force.md "The two-address destination"; tests/probes/c2force_dest.py): commutative
 * two-address instructions whose result is a temp. */
struct D { int a, b; unsigned c; };
int ds_g(int);

/* the variable dies at the add: c2 overwrites the call's result (add eax, esi), `dest` the variable (add esi, eax) */
void ds_dies(struct D *p, int n)
{
    int base = ds_g(n);
    p->a = base * 3;
    base += ds_g(n + 1);
    p->b = base;
}

/* the variable is read after the add: overwriting it needs a copy, which c2 makes; the code stays right */
int ds_live(struct D *p, int n)
{
    int base = ds_g(n);
    p->a = base + ds_g(n + 1);
    p->b = base ^ ds_g(n + 2);
    return base;
}

/* two single-definition temps: either is overwritten, no copy */
void ds_temps(struct D *p, int n)
{
    p->c = (unsigned)(ds_g(n) + 7) ^ (unsigned)(ds_g(n + 1) * 5);
}

/* the masked field insert of M&B 0x4b6070 */
void ds_mask(struct D *p, int n)
{
    unsigned flags = p->c;
    flags ^= ((unsigned)ds_g(n) << 8 ^ flags) & 0xff00;
    p->c = flags;
}

/* no such instruction */
int ds_none(int n)
{
    return ds_g(n) - 1;
}
