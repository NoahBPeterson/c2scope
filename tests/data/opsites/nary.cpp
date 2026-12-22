// Sums of three and more terms against the original's code (tools/opsites.py, docs/c2/symkeys.md 13 "n-ary sorts").
// The base compile against a compile with other keys: /DSWAP first references the locals the other way round, /DPAD=n puts n
// dead initialised locals (one frame key each) in front of them, /DORDER moves one declaration (the light_mesh case).
struct V { float x, y, z, w; };
struct M { V s, f, u, o; };
struct Rec { int id; int kind; int next; int pad; };
extern int  use(...);
extern void sink(const V&);
extern int  g_tab[];

#ifndef PAD
#define PAD 0
#endif
#if PAD > 0
#define P1 int d1 = 0;
#else
#define P1
#endif
#if PAD > 1
#define P2 int d2 = 0; int d3 = 0;
#else
#define P2
#endif
#if PAD > 3
#define P4 int d4 = 0; int d5 = 0; int d6 = 0; int d7 = 0;
#else
#define P4
#endif
#define PADS P1 P2 P4
// the first references (dead stores) of two sets of locals in either order: only their keys change
#ifdef SWAP
#define FIRST(a, b) b; a
#else
#define FIRST(a, b) a; b
#endif

// x87: three and four products, the pointers in locals
void rot(const M* mm, const V* pp, V* out)
{
    PADS
    const M* m; const V* p;
    FIRST(m = 0, p = 0);
    m = mm + 1; p = pp + 1;
    V t;
    t.x = m->s.x * p->x + m->f.x * p->y + m->u.x * p->z;
    t.y = m->s.y * p->x + m->f.y * p->y + m->u.y * p->z;
    t.z = m->s.z * p->x + m->f.z * p->y + m->u.z * p->z + m->o.z;
    sink(t);
    out->x = m->s.x * p->x + m->f.x * p->y + m->u.x * p->z + m->o.x;
    out->y = p->x + p->y + p->z;
    out->z = m->s.z + m->f.z + p->z + m->u.z;
}

// x87 with values held on the stack: which operand is fetched first shows the products' order
void held(const V* a, const V* b, V* out)
{
    PADS
    V fr = a[2];
    use(&fr);
    float nx, ny, nz, k;
    FIRST((nx = 0, ny = 0), (k = 0, nz = 0));
    nx = -b->x; ny = -b->y; nz = -b->z; k = a->w;
    out[0].x = nx * fr.x + ny * fr.y + nz * fr.z;
    out[1].x = nx * a[1].x + ny * a[1].y + nz * a[1].z;
    out[2].x = nz * a[3].x + ny * a[3].y + nx * a[3].z;
    out[0].y *= k;
    out[1].y *= k;
    out[2].y *= k * nx;
}

// a declaration in front of the pointer moves its key by one (mod 8): the order of the first product changes
float order(const V* tab, int n, const V* q)
{
    PADS
    float acc = 0.0f;
    for (int i = 0; i < n; i++) {
#ifdef ORDER
        float alpha = 1.0f;
        const V* v = &tab[i * 3];
#else
        const V* v = &tab[i * 3];
        float alpha = 1.0f;
#endif
        if (n > 4)
            alpha = v->w * 0.25f;
        const V* r = (n & 1) ? q : tab;
        acc += v->x * r->x + v->y * r->y + v->z * r->z;
        acc *= alpha;
    }
    return acc;
}

// integer sums, addresses, and / or / xor of three and four
int isum(int* p, int* q, int n)
{
    PADS
    int a, b, c, d;
    FIRST((a = 0, b = 0), (d = 0, c = 0));
    a = use(1); b = use(2); c = use(3); d = use(4);
    use(a + b + c);
    use(b + d + a + n);
    use(a ^ c ^ d);
    use(a | b | d, a & c & n);
    use(p[a + b], q[c + n]);
    use(a, b, c, d);
    return a * b * c;
}

int addr(Rec* r, int i, int j)
{
    PADS
    char* base; int k;
    FIRST(base = 0, k = 0);
    base = (char*)use(1); k = use(2);
    use(base[k + i], *(int*)(base + k + j * 4), g_tab[k + i]);
    use(r[i].next + r[j].next + k, *(short*)(base + i + k + 6));
    use(&base[i * 12 + k], base + k + i);
    return use(base, k);
}
