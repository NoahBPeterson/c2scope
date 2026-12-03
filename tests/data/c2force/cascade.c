/* c2force derive regressions (tests/probes/c2force_cascade.py; spore-decomp's c2force misses of 2026-12):
   the scratch-rotation cascade (copy6), a reg line that moves a value stock had in the original's register (keep3). Each "original" is this file compiled with directives forced. */
struct S { int a, b, c, d, e, f; };

/* six memory-to-memory copies: six RegAssign scratch picks in rotation (eax ecx edx eax ecx edx). Forcing the
   first moves the cursor, and every later pick takes another register. */
struct S g, h;

void copy6(void)
{
    g.a = h.b;
    g.b = h.c;
    g.c = h.d;
    g.d = h.e;
    g.e = h.f;
    g.f = h.a;
}

/* three values live across calls: three callee-saved registers (keep3). Forcing one of them to another register
   can move a value stock already had in the original's register (the reg side of the cascade). */
extern int ext(int);

int keep3(int a, int b, int c)
{
    int x = ext(a);
    int y = ext(b);
    int z = ext(c);
    ext(x + y);
    ext(y + z);
    return x + y + z;
}

