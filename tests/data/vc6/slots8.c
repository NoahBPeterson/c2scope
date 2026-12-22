/* Slot packing on cl 12.00.8966 (tests/probes/vc6sp5.py; docs/c2/slots.md, port-1200-8966.md section 7).
 * mixed: with /Oy- (an EBP frame) two compiler temporaries share the short's slot; their offsets are in the SYM, not in a
 *   name record.
 * dbl8: c2 aligns the stack (`and esp, -8`), so a double's slot is 8-aligned; k (4 bytes, one use) sorts between x and s
 *   and leaves 4 bytes above s. */
void extd(double *);
void ext(int *);
void extc(char *);
void exts(short *);
double ga[99];
double mixed(int n)
{
    double x, y;
    int i;
    short s;
    char c;
    extd(&x);
    ext(&i);
    extd(&y);
    extc(&c);
    exts(&s);
    return x * y + i + c + s + n;
}
double dbl8(int n)
{
    double x[24], y;
    int i, k;
    double s = 0;
    extd(&y);
    ext(&k);
    for (i = 0; i < n; i++) {
        x[i & 3] += ga[i] * y;
        s += x[(i + 1) & 3] * x[i & 3];
        x[0] = s * x[1];
        x[2] = x[3] * y;
        y = s;
    }
    extd(x);
    extd(&y);
    extd(&y);
    return s + x[1] + y;
}
