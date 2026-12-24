// Self-made source for tests/probes/lift_objects.py: small objects that an /O2 build breaks into dwords and frame slots,
// which the lifter has to write as objects again to get the same code (tools/objforms.py). No calls: selfcheck reads an
// unlinked object.
struct Key { int type, group, instance; };
struct V3 { float x, y, z; __forceinline V3(float a, float b, float c) { x = a; y = b; z = c; } };

// structure assignments between other stores, the copy read back
struct Panel { int a; Key key; bool shown, wide; Key old; int n; };
int ob_copy(Panel* p, const Key& k, bool shown, bool wide)
{
    p->shown = shown;
    p->wide = wide;
    p->old = p->key;
    p->n = 0;
    p->key = k;
    return p->key.type != 0 || !(p->key.group == 0 && p->key.instance == 0) ? p->a : 7;
}

// structure assignments with constants before them
struct Sim { double t, dt; int state; float scale; Key from, to; int n; };
void ob_zero(Sim* s, const Sim* o)
{
    s->t = 0;
    s->dt = 0;
    s->state = 0;
    s->scale = 0;
    s->to = s->from;
    s->from = o->to;
    s->n = o->n;
}

// a small structure made by its constructor and assigned
struct Actor { int id; V3 pos; bool on, off; int n; };
void ob_made(Actor* a)
{
    a->pos = V3(0.0f, 0.0f, 0.0f);
    a->on = false;
    a->off = false;
    a->n = a->id;
}
void ob_built(Actor* a, float s)
{
    a->pos = V3(s, s + s, 0.0f);
    a->n = a->id;
}

// a node put at the end of a list
struct Node { Node* next; Node* prev; int value; };
struct List { int count; Node head; };
void ob_append(List* l, Node* n)
{
    n->prev = l->head.prev;
    n->next = &l->head;
    l->head.prev = n;
    n->prev->next = n;
    l->count = 1;
}

// a set of enumerators
int ob_bits(int k, int a, int b)
{
    if (((1 << k) & 0x7c) != 0)
        a += b;
    return a;
}

// a pair tested, then filled from a pointer
float ob_pair(const float* p, int i)
{
    float v[2];
    if (p[4] >= 0.0f) {
        const float* q = p + 4;
        v[0] = q[0];
        v[1] = q[1];
        return v[i];
    }
    return 0.0f;
}
