/* c2force's register-argument review (tests/probes/c2force_regarg.py; docs/c2/c2force.md "Register arguments at a
 * call"; the c2force audit of 2026-11-30, the second hole). Each "_r" function is the same body calling a __fastcall
 * sibling that takes one more register argument: "retail".
 *
 * acc: stock cl gives acc's sum s edx and the other loop value (p or i) ecx; acc_r passes s to hf in ecx, so the two
 *   swap. Forcing s into ecx (and the other into edx) makes acc's code acc_r's byte for byte: s's last use is the
 *   store to g, its value stays in ecx up to the call. Retail's hf reads it; our h takes nothing.
 * two: our call passes i in ecx (hf); two_r passes s in edx too (hf2). Stock cl (13.10, 14.00) gives two s in eax and
 *   n in edx; forcing s into edx (n eax) gives two_r's bytes. cl 15.00 unrolls the loop and two_r keeps one more
 *   instruction, so there the derive ends above bdiff 0.
 * walk: hf(i) against hf2(i, s) as two, with a loop cl does not unroll: stock cl leaves s in edx itself, as walk_r
 *   does: a NOTE, no forced choice put it there. */
int g, cnt;
extern void h(void);
extern void __fastcall hf(int);
extern void __fastcall hf2(int, int);
void acc(int *p)
{
    int i = 0, s = 0;
    while (p[i]) {
        s += p[i];
        i++;
    }
    g = s;
    h();
    cnt += 2;
}
void acc_r(int *p)
{
    int i = 0, s = 0;
    while (p[i]) {
        s += p[i];
        i++;
    }
    g = s;
    hf(s);
    cnt += 2;
}
void two(int *p, int n)
{
    int i, s = 0;
    for (i = 0; i < n; i++)
        s += p[i];
    g = s;
    hf(i);
    cnt++;
}
void two_r(int *p, int n)
{
    int i, s = 0;
    for (i = 0; i < n; i++)
        s += p[i];
    g = s;
    hf2(i, s);
    cnt++;
}
void walk(int *p)
{
    int i = 0, s = 0;
    while (p[i]) {
        s += p[i];
        i++;
    }
    g = s;
    hf(i);
    cnt++;
}
void walk_r(int *p)
{
    int i = 0, s = 0;
    while (p[i]) {
        s += p[i];
        i++;
    }
    g = s;
    hf2(i, s);
    cnt++;
}
