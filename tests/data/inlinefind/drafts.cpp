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

int start() { Node n = { 1, 2, 0 }; return use_roll(&n) + use_reach(&n) + use_total(&n, 3) + use_band(&n, 4); }
