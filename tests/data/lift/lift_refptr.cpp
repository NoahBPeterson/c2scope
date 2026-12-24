// Self-made source for tests/probes/lift_refptr.py: reference counts, iterators passed by value and last calls that are
// jumps (tools/refptr.py, tools/iterparam.py). The only calls are virtual ones: selfcheck reads an unlinked object.
struct Counted { virtual void grab() throw(); virtual void drop() throw(); int n; };
struct Ref {
    Counted* p;
    Ref() : p(0) {}
    Ref(Counted* q) : p(q) { if (p) p->grab(); }
    Ref(const Ref& o) : p(o.p) { if (p) p->grab(); }
    ~Ref() { if (p) p->drop(); }
    Ref& operator=(const Ref& o) { return *this = o.p; }
    Ref& operator=(Counted* q) { if (q != p) { Counted* old = p; if (q) q->grab(); p = q; if (old) old->drop(); } return *this; }
};

// the smallest first, moved up by one each time
void rp_front(Ref* first, Ref* last)
{
    Ref v(*last);
    while (last != first) {
        *last = *(last - 1);
        --last;
    }
    *first = v;
}

// what is asked for goes into a counted local
struct Maker { virtual void other() throw(); virtual void make(int kind, Counted** out) throw(); };
int rp_made(Maker* m, int kind)
{
    Ref r;
    m->make(kind, &r.p);
    if (r.p != 0) return r.p->n;
    return -1;
}

// iterators by value, one returned
struct Item { int a; float b; short c, d; };
template <class T> struct Iter { T* p; Iter(T* q) : p(q) {} };
struct ConstIter { const Item* p; };
struct ConstRefIter { const Ref* p; };
Iter<Item> it_copy(ConstIter first, ConstIter last, Item* dest)
{
    Iter<Item> cur(dest);
    for (; first.p != last.p; ++first.p, ++cur.p)
        if (cur.p) { const Item* s = first.p; cur.p->a = s->a; cur.p->b = s->b; cur.p->c = s->c; cur.p->d = s->d; }
    return cur;
}

// the last call is a jump though a local's address went elsewhere
void tc_made(Maker* m, int* n)
{
    if (*n > 0) {
        *n = 0;
        return;
    }
    Counted* __restrict e;
    {
        Counted* got = 0;
        m->make(1, &got);
        e = got;
    }
    if (e) e->drop();
}

// elements with member objects: cl keeps a pointer to the second one's middle beside the loop's
struct Axis { float a, b, c; __forceinline Axis& operator=(const Axis& o) { a = o.a; b = o.b; c = o.c; return *this; } };
struct Knot { float w; Axis u, v; int tag; };
struct Knots { Knot* p; };
struct KnotsOut { Knot* p; __forceinline KnotsOut(Knot* q) : p(q) {} };
KnotsOut gr_copy(Knots first, Knots last, Knot* to)
{
    KnotsOut r(to);
    for (; first.p != last.p; ++first.p, ++r.p)
        if (r.p) {
            const Knot* s = first.p;
            r.p->w = s->w;
            r.p->u = s->u;
            r.p->v = s->v;
            r.p->tag = s->tag;
        }
    return r;
}

// a counted pointer passed by value: let go of by the function that gets it, copied into the argument's place by its caller
int rp_before(Counted* a, Counted* b);
__declspec(noinline) void rp_up(Ref* first, int at, int top, Ref v)
{
    for (int i = (at - 1) >> 1; at > top && rp_before(first[i].p, v.p); i = (at - 1) >> 1) {
        first[at] = first[i];
        at = i;
    }
    first[at] = v;
}
void rp_all(Ref* first, Ref* last)
{
    int n = last - first;
    if (n >= 2) {
        int h = ((n - 2) >> 1) + 1;
        do {
            --h;
            rp_up(first, h, n, first[h]);
        } while (h != 0);
    }
}
