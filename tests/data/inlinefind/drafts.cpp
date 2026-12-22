// The draft side of tools/inlinefind.py (tests/probes/inlinefind_drafts.py). MODE 0 is the "original": four helpers inlined, whose
// code begins with a call, a load, a push and a compare. The drafts: MODE 0 again, 1 calls them, 2 writes them out, 3 lacks them.
struct Node { int a, b; Node* next; };
int seed, out[8];
__declspec(noinline) int ext0(int v) { seed = seed * 31 + v; return seed >> 3; }

#if MODE == 1
#define HELPER __declspec(noinline)
#else
#define HELPER __forceinline
#endif
HELPER int roll(int n) { int r = ext0(n); return r % 937 + 41; }
HELPER int reach(Node* s) { return (s->a * 77 + s->b) ^ 0x3c5; }
HELPER int total(Node* s, int k) { int t = 13; while (s) { t += ext0(s->a ^ 0x155) * k; s = s->next; } return t; }
HELPER int band(int v) { if (v == 1907) return 3; if (v > 611) return 88; return v * 5 + 1; }

// MODE 0 has a template's member inlined, MODE 1 calls it. What fits the place by its code is the instance for another type
// (its own callee is another function): the draft's call of the twin must be named.
template <class T> __declspec(noinline) void grow(T* to, int n) { seed += n * 3 + sizeof(T); to[0] = T(); }
template <class T> struct Bag {
    T* data; int used, room;
    HELPER void add(T v) { if (used == room) { grow(data, used + 1907); room += 611; } data[used++] = v; }
};
int use_bag(Bag<Node*>* b, Node* p)
{
    out[5] = p->a;
#if MODE != 3
    b->add(p);
#endif
    return out[5] + 6;
}
int fill(Bag<int>* b, int v)
{
    out[4] = v;
    b->add(v);
    return v * 3;
}

// Globals: in the image an address is one constant with the offsets beside it, the draft's object has a symbol and an offset. A table
// read at an index, and a field inside a structure.
struct Clock { int slot, from; };
struct World { int day, hour, rate; };
int ticks[16];
World world;
HELPER int lap(Clock* c) { return (ticks[c->slot + 3] - c->from) * 611 + world.hour; }
int use_lap(Clock* c, int n)
{
    out[3] = n;
#if MODE < 2
    return lap(c + 1) ^ n;
#elif MODE == 2
    int d = ticks[c[1].slot + 3] - c[1].from;
    return (d * 611 + world.hour) ^ n;
#else
    return c[1].from ^ n;
#endif
}

int use_roll(Node* p)
{
    out[1] = p->b;
#if MODE < 2
    out[0] = roll(p->a);
#elif MODE == 2
    int r = ext0(p->a);
    out[0] = r % 937 + 41;
#else
    out[0] = ext0(p->a) + 4;
#endif
    return out[1] + 6;
}

int use_reach(Node* p)
{
    out[2] = p->a;
#if MODE < 2
    return reach(p->next) + out[3];
#elif MODE == 2
    return ((p->next->a * 77 + p->next->b) ^ 0x3c5) + out[3];
#else
    return p->next->a + out[3];
#endif
}

int use_total(Node* p, int n)
{
    out[4] = n;
#if MODE < 2
    return total(p->next, n + 2) - out[5];
#elif MODE == 2
    int t = 13;
    for (Node* s = p->next; s; s = s->next) t += ext0(s->a ^ 0x155) * (n + 2);
    return t - out[5];
#else
    return ext0(n) - out[5];
#endif
}

int use_band(Node* p, int n)
{
    out[6] = n;
#if MODE < 2
    out[7] = band(p->a);
#elif MODE == 2
    int v = p->a;
    if (v == 1907) out[7] = 3; else if (v > 611) out[7] = 88; else out[7] = v * 5 + 1;
#else
    out[7] = p->a;
#endif
    return n + 9;
}

int start() { Node n = { 1, 2, 0 }; Bag<int> c = { out, 1, 2 }; Bag<Node*> d = { &n.next, 0, 1 }; Clock k[2] = { { 0, 1 }, { 1, 2 } }; return use_lap(k, 3) + use_bag(&d, &n) + fill(&c, 5) + use_roll(&n) + use_reach(&n) + use_total(&n, 3) + use_band(&n, 4); }
