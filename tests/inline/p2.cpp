struct E { int a, b; E(); };
E::E() : a(0), b(0) {}
struct Q { int x; E e[8]; int y; Q(); };
Q::Q() : x(-1), y(0) {}
int small(int v) { return v * 3 + 1; }
int big(int v) { int s = 0; for (int i = 0; i < v; i++) { s += i * v; if (s > 1000) s -= v; } return s; }
int huge(int v) { int s = 0; for (int i = 0; i < v; i++) { s += i * v; if (s > 1000) s -= v; if (s & 1) s ^= v * 7; if (s < -9) s += 3 * v; s = s * 13 + i; } return s; }
extern "C" int caller(int v) { int r = small(v) + big(v); if (v > 3) r += big(v + 1); for (int k = 0; k < v; k++) r += huge(k); return r; }
