// Source control flow that cl turns into jumps no structured statement has (tests/probes/lift_srcflow.py; docs/c2/lift2il.md
// "Source control flow"): the lift writes the source's statements again, no flag variable and no do/while (0).
extern "C" int g1(int);
extern "C" int g2(int, int);
extern "C" int* g3(int);
struct S { int a, b, c, d; };

// one test in two ifs: the jump goes past the second if's test
int sf_thread(int x, int a, int b, int n)
{
    if (x || a) n += g1(1);
    if (x || b) n += g2(n, 2);
    return n;
}

// the same short return written twice: cl merges the two, the second one jumps back
int sf_return(S* p, int n)
{
    if (p->a != 0) return -1;
    if (p->b == n) {
        g1(n);
        if (p->c != 0) return -1;
        p->d = n;
    }
    return g2(p->d, n);
}

// the same, reached from two tests further up, the second return with work before it
int sf_return2(S* p, int n)
{
    if (p->a != n) {
        if (p->b == 0) return 0;
        n = g1(p->b);
        p->c = n;
    }
    if (g2(p->a, n) == 0) return 0;
    p->d = n;
    return g1(n + 1);
}

// `size ? 2 * size : 1`, then a test of it: the 1 jumps past the test
void sf_grow(S* p, int x)
{
    int n = p->a > 0 ? p->a * 2 : 1;
    int* q = n ? g3(n * 8) : 0;
    p->b = (int)q;
    g2(n, p->c);
    if (x != 0) g1(x);
    p->d = g2(n, x);
    p->c = n;
}
