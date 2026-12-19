// the lifter's /O2 shapes of 2026-12-10 (tests/probes/lift_shapes.py): one function each
#include <string.h>
#include <stdlib.h>
struct V { int* b; int* e; };

// x / 196 - 1: the quotient's last add merged with the - 1
int sh_div(V* v) { return ((char*)v->e - (char*)v->b) / 196 - 1; }
// two quotients in one sum
int sh_div2(int a, int b, int c) { return b * 8 + a / 28 + c / 28 - 8; }
unsigned sh_div33(unsigned x) { return x / 7; }

int sh_strcmp(const char** t, const char* s)
{
    int i = 0;
    while (strcmp(t[i], s) != 0) {
        ++i;
        if (i >= 288)
            return -1;
    }
    return i;
}
int sh_wcscmp(const wchar_t* a, const wchar_t* b) { return wcscmp(a, b) * 3; }

int* sh_new(int n) { return new int[n]; }

void sh_add64(__int64* p, int a, int b) { *p += (__int64)(unsigned)a - (__int64)(unsigned)b; }

int sh_callarg(int x, int (*f)(int)) { return f(x) + 1; }

// divisions by powers of two, the cdq's other uses
int sh_half(int a, int b) { return a / 2 * 3 + b / 2; }
int sh_div8(int a, int* p) { p[1] = a; return a / 8 + p[0]; }
int sh_abs(int a, int b) { return abs(a) * b; }
__int64 sh_i64(int);
// an __int64 result read in halves
int sh_pair(int* p) { __int64 x = sh_i64(1); p[3] = (int)x; return p[0] + (int)(x >> 32); }
