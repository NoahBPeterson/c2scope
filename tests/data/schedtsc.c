/* c2sched --verify: an instruction whose cost only the table SchmdInitialize loads has (rdtsc: 11 cycles) */
unsigned __int64 __rdtsc(void);
#pragma intrinsic(__rdtsc)
void g(int);
int tsc_sum(int *p, int n)
{
    unsigned t = (unsigned)__rdtsc();
    int a = p[0] * n, b = p[1] * 3;
    p[2] = a;
    g(b);
    p[3] = (unsigned)__rdtsc() - t;
    return a + b + p[4];
}
