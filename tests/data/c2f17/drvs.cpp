/* runs s.cpp: as drvf.cpp; every element `use` is given is written before it is read back */
#include <stdio.h>
extern "C" {
static unsigned H = 17;
int fr(int, int); int sh(int); int oc(int); int cv(int, int); int g(int x) { H = H * 31 + x; return 0; }
void use(int *p, int n) { static int k; int i; if (n == 4) H = H * 31 + p[0] * 5 + p[n - 1]; H += ++k; for (i = 0; i < n; i++) p[i] = (int)(H >> i) & 1023; }
void usec(char *p) { *p = (char)(H & 63); }
int two(int a, int) { H = H * 31 + a; return a * 3; }
}
int main() { int a, b; for (a = 0; a < 9; a++) for (b = 0; b < 9; b++) H = H * 31 + fr(a, b) + sh(b), H = H * 31 + oc(a), H = H * 31 + cv(a, b); printf("%u\n", H); return 0; }
