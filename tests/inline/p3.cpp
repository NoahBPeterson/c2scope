volatile int g1, g2, g3;
int br(int v) { if (v > 3) { g1 = v; g2 = v * 7; g3 = v + 9; } else { g2 = v; g1 = v * 5; g3 = v - 2; } if (v & 8) g1 += 3; return g1 ^ v; }
int lp1(int v) { int s = 0; for (int i = 0; i < v; i++) s += i; g1 = v; g2 = v * 3; g3 = v + 1; g1 = g2 + g3; return s; }
int lp2(int v) { int s = 0; for (int i = 0; i < v; i++) { s += i * v; g1 = s; g2 = s + 3; g3 = s ^ i; } return s; }
extern "C" int caller(int v) { return br(v) + lp1(v) + lp2(v); }
