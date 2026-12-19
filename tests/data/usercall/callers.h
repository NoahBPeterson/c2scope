/* Callers: exported, so they keep the standard convention. Each keeps its arguments live across the call. */
#define X __declspec(dllexport)
X int c_ebx(int *p, int a, int b) { int r = k_ebx(a); p[0] = r; p[1] = b; p[2] = a; return r; }
X int c_ediesi(int *p, int a, int b) { int r = k_ediesi(p, a); p[1] = a; p[2] = b; return r; }
X int c_ebxesiedi(int *p, int a, int b) { int r = k_ebxesiedi(p, a, b); p[1] = a; p[2] = b; return r; }
X int c_eaxecx(int *p, int a, int b) { int r = k_eaxecx(a); p[0] = r; p[1] = b; p[2] = a; return r; }
X int c_eax(int *p, int a, int b) { int r = k_eax(a, b); p[0] = r; p[1] = b; p[2] = a; return r; }
