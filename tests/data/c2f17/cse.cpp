// c2force17 probe: `s->a[i]` and `s->a[i] * 7` are read twice; `cse FUNC L<a>#k off` computes one again
struct S { int a[64]; }; int g(int);
int cs(S* s, int i) { int r = 0; if (s->a[i] > 3) r += s->a[i] * 7; g(r); return r + s->a[i] * 7; }
