/* c2force's two reviews on cl 12.00 (VC6; tests/probes/c2force_retval.py, c2force_regarg.py), where retval.c's sum and
 * regarg.c's walk do not show them: stock cl 12.00 already gives sum's s eax (sum's code is sum_r's without forcing),
 * and gives walk's s esi, not walk_r's edx. The "_r" functions are "retail", as in those files.
 *
 * last: stock gives s edx and the loaded value eax; last_r returns s, in eax. Forcing makes last's code last_r's, and s
 *   then stays in eax at the ret: a REVIEW.
 * keep: stock leaves t in edx at the call to hf(n) itself, as keep_r's hf2(n, t) has it, in the same code: a NOTE. */
int g, cnt, lim, low, top;
extern void __fastcall hf(int);
extern void __fastcall hf2(int, int);
void last(int *p)
{
    int i = 0, s = 0;
    while (p[i]) {
        s += p[i];
        i++;
    }
    g = s;
}
int last_r(int *p)
{
    int i = 0, s = 0;
    while (p[i]) {
        s += p[i];
        i++;
    }
    g = s;
    return s;
}
void keep(int n)
{
    int t;
    top = n;
    t = lim;
    g = t;
    t = low;
    low = lim;
    lim = t;
    hf(n);
    cnt++;
}
void keep_r(int n)
{
    int t;
    top = n;
    t = lim;
    g = t;
    t = low;
    low = lim;
    lim = t;
    hf2(n, t);
    cnt++;
}
