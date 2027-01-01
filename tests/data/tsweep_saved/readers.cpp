// tests/tsweep_saved.py: listing shapes for the readers and scores (jump and byte index tables, EH funclets, globals,
// x87 / SSE, rep movs, loop pads, calls through pointers).
struct S { int a, b, c[8]; };
struct D { D(); ~D(); int v; };
extern int g[8];
extern S gs;
extern const char* names[];
void ext(int*);
void (*fp)(int);
int sw(int k, int x) {
    switch (k) {
    case 0: return x + 1;
    case 1: return x * 3;
    case 2: ext(&x); return x;
    case 3: return g[1] + x;
    case 4: return gs.b - x;
    case 5: return x << 2;
    case 7: return x >> 1;
    default: return 0;
    }
}
int sparse(int k) {
    switch (k) { case 1: return 5; case 3: return 9; case 4: return 11; case 9: return 2; case 12: return 7; case 14: return 1;
                 case 20: return 100; case 21: return 101; case 22: return 4; }
    return -1;
}
int globals(int i) { gs.a = i; gs.b = g[2] + g[3]; if (names[i]) fp(gs.c[1]); return g[i & 7] + 0x500000 + gs.c[7]; }
int eh(int n) { D d; ext(&d.v); if (n) { D e; ext(&e.v); return e.v; } return d.v; }
double fl(double* p, int n) { double s = 0; for (int i = 0; i < n; i++) s += p[i] * 2.5 - 1.0; return s; }
void copy(S* d, const S* s) { *d = *s; }
unsigned loop(const unsigned char* p, unsigned n) { unsigned h = 0; while (n--) { h = h * 31 + *p++; if (h & 1) h ^= 0x80001; } return h; }
