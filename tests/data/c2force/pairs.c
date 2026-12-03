/* c2force's pair trials (tests/probes/c2force_pairs.py; docs/c2/c2force.md "Pair trials"): moves that only help
   together. Each "original" is this file compiled with directives forced. */
extern int ext(int);

/* x and y live across calls (callee-saved registers); w too, with many uses: a wrong register for w costs more than
   x and y trading registers gains, so a set with the trade and a wrong w line is worse than none (drop_worse leaves
   the kind out), and only the trade's two lines, together, give the original. */
int trade(int a, int b, int c, int *p)
{
    int x = ext(a);
    int y = ext(b);
    int w = ext(c);
    ext(x + 1);
    ext(y + 2);
    p[0] = w;
    p[1] = w + 1;
    p[2] = w ^ 3;
    p[3] = w * 5;
    p[4] = w - 7;
    p[5] = w | 9;
    ext(w);
    return x - y + w;
}
