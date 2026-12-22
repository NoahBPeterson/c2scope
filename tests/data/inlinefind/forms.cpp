// The forms of code the analysis has to read (tests/inlinefind_rs_diff.py fixtures): a jump table, imports, float
// constants and compares, bit fields, wide products and divisions, struct copies, string instructions, tail calls.
#include <string.h>
struct Big { int v[24]; };
struct Bits { unsigned a : 3, b : 7, c : 1, d : 12; short s; char k; float f[4]; double g; Big big; };
extern "C" __declspec(dllimport) int __stdcall taken(int, const char*);
__declspec(dllimport) int other(Bits*);
extern int touch(Bits*, int);
extern "C" int __stdcall std_two(int, int);
extern "C" int __fastcall fast_three(int, int, int);
extern Bits shared;

int pick(Bits* b, int n)
{
    switch (n) {
    case 0: return touch(b, 3);
    case 1: b->a = n + 1; break;
    case 2: b->b = b->a ^ 5; return other(b);
    case 3: return taken(b->s, "three");
    case 4: b->c = !b->c; break;
    case 5: b->d += 9; return std_two(n, b->k);
    case 6: return fast_three(1, 2, b->s);
    case 7: b->s = (short)(b->s >> 3); break;
    default: return -1;
    }
    return touch(b, b->d);
}

float mix(Bits* b, float x, double y)
{
    float r = 0.1f;
    for (int i = 0; i < 4; i++) {
        if (b->f[i] < x) r += b->f[i] * 0.78815460205078125f;
        else if (b->f[i] >= 2.5f) r -= x / b->f[i];
    }
    if (r == b->g || y != 1e30) b->g = y - r;
    return r > 1.0f ? 1.0f : r;
}

unsigned wide(unsigned __int64* p, unsigned a, int b)
{
    *p = (unsigned __int64)a * a;
    p[1] += *p >> 7;
    return a / 10 + a % 7 + b / 12 - (b >> 31) + (a >= (unsigned)b) + (b < 4 ? 17 : 90);
}

void copy(Bits* a, const Bits* b, char* t)
{
    a->big = b->big;
    shared.big = a->big;
    memset(t, 0, 64);
    a->k = (char)strlen(t);
    if (!strcmp(t, "word")) a->s = b->s;
}

int tail(Bits* b) { b->k ^= 0x11; return touch(b, b->k & 0x1f); }
