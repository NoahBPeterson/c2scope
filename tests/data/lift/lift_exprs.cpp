// expressions the lift had as chains of named steps (tests/probes/lift_exprs.py, tools/exprform.py): one function each
struct Src { const unsigned char* next; int left; void* pad; int (*fill)(void*); };
struct Dec { int code; int pad[4]; Src* src; int size; void (*note)(Dec*, int); };

// a byte reader: the pointer and the count are one variable each, stepped in place; the sum is built up in one
int ex_bytes(Dec* d)
{
    Src* s = d->src;
    const unsigned char* p = s->next;
    int n = s->left;
    int v;
    if (n == 0) {
        if (!s->fill(d))
            return -1;
        p = s->next;
        n = s->left;
    }
    n--;
    v = *p++ << 8;
    if (n == 0) {
        if (!s->fill(d))
            return -1;
        p = s->next;
        n = s->left;
    }
    n--;
    v += *p++;
    d->code = 81;
    d->note(d, v);
    d->size = v;
    s->next = p;
    s->left = n;
    return 1;
}

struct Comp { int id, h, v; };
struct Img { int n; Comp* c; int maxh, maxv; void (*err)(Img*); };

// a maximum that reads both operands again, a range test that reads the member in each comparison
void ex_max(Img* m, Comp* c)
{
    if (c->h <= 0 || c->h > 4 || c->v <= 0 || c->v > 4)
        m->err(m);
    m->maxh = m->maxh > c->h ? m->maxh : c->h;
    m->maxv = m->maxv > c->v ? m->maxv : c->v;
}

// x * 8 as an argument (three adds)
int ex_mul8(int* p, int (*f)(int, int)) { return f(p[2] * p[3], p[5] * 8); }
