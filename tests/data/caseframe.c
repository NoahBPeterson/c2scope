/* scratch --cases (tests/run_tests.py, case_report_tests): a switch whose cases pass frame arrays that are all live at
   once, so that every slot above a changed element moves. The tests replace the two marks in case 3. */
int g[64]; int h[64]; short s[64];
void take(int *, int);
int frames(int op, int *p, int a, int b)
{
    int r0[2], r1[3], r2[4], r3[5], r4[6], r5[7], r6[8], r7[9];
    take(r0, 0); take(r1, 1); take(r2, 2); take(r3, 3); take(r4, 4); take(r5, 5); take(r6, 6); take(r7, 7);
    switch (op) {
    case 0: take(r0, a); break;
    case 1: g[a + 21] = p[b + 10] + h[25]; break;
    case 2: take(r5, g[a + 13]); break;
    case 3: { int x[2]; take(x, b); } /*one more*/ break;
    case 4: take(r3, a); break;
    case 5: g[a + 27] = p[b + 24] + h[28]; break;
    case 6: take(r0, g[a + 25]); break;
    case 7: h[b + 22] = p[18] + p[a + 2]; break;
    case 8: take(r6, a); break;
    case 9: g[a + 28] = p[b + 16] + h[26]; break;
    case 10: take(r3, g[a + 9]); break;
    case 11: h[b + 22] = p[3] + p[a + 7]; break;
    case 12: take(r1, a); break;
    case 13: g[a + 5] = p[b + 13] + h[17]; break;
    case 14: take(r6, g[a + 29]); break;
    case 15: h[b + 9] = p[14] + p[a + 19]; break;
    case 16: take(r4, a); break;
    case 17: g[a + 5] = p[b + 20] + h[9]; break;
    case 18: take(r1, g[a + 2]); break;
    case 19: h[b + 25] = p[8] + p[a + 15]; break;
    case 20: take(r7, a); break;
    case 21: g[a + 10] = p[b + 7] + h[29]; break;
    case 22: take(r4, g[a + 26]); break;
    case 23: h[b + 14] = p[7] + p[a + 26]; break;
    case 24: take(r2, a); break;
    case 25: g[a + 27] = p[b + 4] + h[6]; break;
    case 26: take(r7, g[a + 21]); break;
    case 27: h[b + 21] = p[16] + p[a + 6]; break;
    }
    take(r0, 0); take(r1, 1); take(r2, 2); take(r3, 3); take(r4, 4); take(r5, 5); take(r6, 6); take(r7, 7);
    return 0;
}
