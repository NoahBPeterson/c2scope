// c2force x64 partial covers (docs/c2/c2force.md "x64 partial covers", cl 17.00): nine values live across every call
// take the callee-saved registers, so p (live from the entry to the stores, across the calls) has no register that
// covers its whole region: NColBestCoverage gives its region #1 rax over 24..31 (the part after the calls) and the rest
// is processed again (rcx at its first tuple). `reg pc2 p#1 rdx` picks another partial cover of that region; c (a
// full cover, r14d / its family) refused: c2 never takes a partial cover when a full one exists.
// tests/probes/c2force64.py (c2force64_partial_tests), partialdrv64.cpp.
extern "C" int g(int);
extern "C" int pc2(int *p, int n) {
  int a = g(1), b = g(2), c = g(3), d = g(4), e = g(5), f = g(6), h = g(7), i = g(8), j = g(9);
  int x = p[n] * 7;
  p[1] = x + 3; p[2] = x ^ 5; p[3] = x * x; p[4] = x - n;
  g(0);
  return a + b * 2 + c * 3 + d * 4 + e * 5 + f * 6 + h * 7 + i * 8 + j * 9 + x;
}
