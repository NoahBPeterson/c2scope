/* c2force T40 M1: GlobalOptimize's copy propagation and CSE (docs/c2/c2force.md "Copy propagation and CSE") */
int cse(int a, int b, int c)
{
    int x = (a * b) / c;            /* a * b once ... */
    int y = (a * b) + c;            /* ... reused here: the second multiply is CSE'd */
    return x ^ y;
}

int copy(int *p, int n)
{
    int t = n;                      /* t is a copy of n: its uses read n */
    p[0] = t + 1;
    p[1] = t * 3;
    return t;
}
