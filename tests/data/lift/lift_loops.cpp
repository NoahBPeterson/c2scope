// Counted loops as a source writes them (tests/probes/lift_loops.py): c2 turns each into a guard, a bottom test and
// stepped pointers, and the lift has to write the loop c2 started from (tools/loopform.py).
struct Lp { int id; int a; float f; int b; int pad[7]; };
struct LpVec { Lp* begin; Lp* end; Lp* cap; };
struct LpOwner { int x[5]; LpVec v; int n; int key[7]; };
extern void lp_use(int, int);
extern int lp_get(int);

// an index beside a second one: two offsets, one counter
void lp_index(LpOwner* o, int k)
{
    for (int i = 0; i < o->n; i++) {
        if (o->v.begin[i].id == k)
            lp_use(o->v.begin[i].a, i);
        lp_use(o->v.begin[i].b, k);
    }
}

// the bound read in the test, an element's middle field
bool lp_find(LpOwner* o, int k)
{
    Lp* base = o->v.begin;
    for (int i = 0; i < o->v.end - base; i++) {
        if (base[i].a == k || base[i].a == o->x[1])
            return true;
    }
    return false;
}

// a fixed count, the counter used for nothing else
void lp_fixed(LpOwner* o)
{
    for (int i = 0; i < 7; i++)
        if (o->key[i])
            lp_use(o->key[i], 1);
}

// two rows of the same index: one pointer and a difference
void lp_rows(int** in, int** out, int n)
{
    for (int r = 0; r < n; r++) {
        int* s = in[r];
        int* d = out[r];
        lp_use(s[0], d[1]);
        lp_use(d[0], s[1]);
    }
}

// the copy of a string, both pointers stepped
void lp_copy(LpOwner* o, const unsigned short* s, unsigned short* d)
{
    unsigned short c;
    unsigned short* e = d + 9;
    do {
        c = *s;
        *e = c;
        ++s;
        ++e;
    } while (c);
    lp_use(o->n, 3);
}

// pointers that go down before they are read
int** lp_back(int** first, int** last, int** dst)
{
    while (last != first) {
        int* s = *--last;
        int* old = *--dst;
        if (s != old) {
            if (s)
                ++s[5];
            *dst = s;
            if (old)
                lp_use(old[5], 1);
        }
    }
    return dst;
}

// a search over [begin, end) with the end read in the test
Lp* lp_scan(LpOwner* o, int k)
{
    Lp* p = o->v.begin;
    for (; p != o->v.end; ++p) {
        if (p->b == k)
            return p;
    }
    return 0;
}
