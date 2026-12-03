/* c2force x87 probes for cl 14.00 / 15.00, where x87 values are Color's class 1 (docs/c2/c2force.md "x87" (d);
   tests/probes/c2force_x87.py). Called by x87colordrv.c. */
extern void fsink(double a, int b);
double gq[16];

/* seven values live across a statement that needs three x87 temporaries at once: globregs + temporaries <= 8, so the
   two coloured last (equal priorities: the smallest defOrd, f and g) are cut around that statement by InsertSplitPoints
   (stored after their def, read from memory after it: x87.md section 2). `fpreg g st` pops g first: g stays whole and
   e is cut in its place (f still is); `fpreg a mem` leaves a in memory */
void press(const double *p)
{
    double a = p[0] * p[7], b = p[1] * p[7], c = p[2] * p[7], d = p[3] * p[7], e = p[4] * p[7], f = p[5] * p[7],
           g = p[6] * p[7];
    gq[0] = (p[8] - p[9]) / (p[10] - p[11]) * ((p[12] - p[13]) / (p[14] - p[15]));
    gq[1] = a + b + c + d + e + f + g;
    gq[2] = a * b * c * d * e * f * g;
}

/* x lives across a call to an external function: the call kills GF0..GF7, so OrderGlobregs splits x there before any
   pop whatever its priority (both pieces are on the stack already: `fpreg x st` changes nothing), `fpreg x mem` keeps
   every piece in memory */
void across(const double *p)
{
    double x = p[0] * p[1];
    gq[3] = x + p[2];
    fsink(x, 1);
    gq[4] = x * p[3] + x;
}

/* the shape of Spore's SP::RotateSH row (x87.md 10.1), small: a coefficient k crosses the call, so OrderGlobregs
   splits it and its pieces are re-costed at a larger P; r (a row value, three uses, never split) is costed once. Four
   such coefficients: P grows by four between the passes, so the coefficients' row pieces (cost 6) outrank r (cost 8)
   and the row's values fill the stack: r is cut by InsertSplitPoints and read from memory (Spore RotateSH's R6[0][0]
   against the dq pieces). `fpreg r st` pops r first (retail's order there): r stays whole, a row value gives way */
void rowk(const double *m, double *o, double s)
{
    double k1 = s * 1.625, k2 = s * 0.375, k3 = s * 2.125, k4 = s * 0.875, r = m[0] * m[1];
    double a = m[2] * m[3], b = m[4] * m[5], c = m[6] * m[7];
    o[0] = (a - r * k1) / (b + k2 * c) + (a * k3 - r) / (b * c + k4) + r * (a + b + c) + k1 * k2 + k3 * k4;
    fsink(o[0], 0);
    o[1] = k1 * m[10] + k2 * m[11] + k3 * m[12] + k4 * m[13];
    o[2] = k1 * m[14] + k2 * m[15] + k3 * m[16] + k4 * m[17];
}
