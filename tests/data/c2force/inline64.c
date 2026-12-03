/* c2force `inline` probes on x64 (cl 17.00; docs/c2/c2force.md "Inline decisions", x64): inline.c's questions, with
   a callee the 17.00 cost model refuses (inline.c's big it inlines) and a call-graph back edge.
   two      two sites of the tiny add1: c2 inlines both; `inline two add1#2 no` keeps the second a call
   callbig  big is too large for the cost model: `inline callbig big yes` inlines it
   callal   al has _alloca: `yes` overrides the cost model, then GetInlinee keeps the call (refused later)
   deep     inline_depth(0): inner's site is rejected before the cost model: `yes` is refused (depth)
   callva   va is varargs, never an inline candidate: `yes` is refused (not a candidate)
   callfi   fi is __forceinline: `no` keeps the call (correct code: fi is compiled out of line too)
   nest     inner twice, each inlining add1: sites inner#1, inner#1/add1#1, inner#2, inner#2/add1#1
   odd      odd and even call each other: one of the two is compiled first, so the other's site is weighed on the
            IL-size path (no call-graph node yet): `yes` there is refused (il-path) */
#include <malloc.h>

volatile int g;

static int add1(int x) { return x + 1; }

int big(int x)
{
    g = x; g = x + 1; g = x + 2; g = x + 3; g = x + 4; g = x + 5; g = x + 6; g = x + 7;
    g = x + 8; g = x + 9; g = x + 10; g = x + 11; g = x + 12; g = x + 13; g = x + 14; g = x + 15;
    g = x * 2; g = x * 3; g = x * 5; g = x * 6; g = x * 7; g = x * 9; g = x * 10; g = x * 11;
    g = x ^ 1; g = x ^ 2; g = x ^ 3; g = x ^ 4; g = x ^ 5; g = x ^ 6; g = x ^ 7; g = x ^ 8;
    g = x - 1; g = x - 2; g = x - 3; g = x - 4; g = x - 5; g = x - 6; g = x - 7; g = x - 8;
    return x * 3;
}

int al(int n)
{
    char *p = (char *)_alloca(n + 1);
    p[0] = (char)n;
    g = p[0]; g = n + 1; g = n + 2; g = n + 3; g = n + 4; g = n + 5; g = n + 6; g = n + 7; g = n + 8; g = n + 9;
    return n + 2;
}

int va(int n, ...) { return n * 5; }

__forceinline int fi(int x) { return x * 7 + 1; }

int inner(int x) { return add1(x) * 2; }

int two(int x) { return add1(x) + add1(x * 3); }

int callbig(int x) { return big(x) + 1; }

int callal(int n) { return al(n) + 1; }

int callva(int n) { return va(n, 1, 2) + 1; }

int callfi(int x) { return fi(x) + 2; }

int nest(int x) { return inner(x) + inner(x + 5); }

#define G4(k) g = n + k; g = n ^ k; g = n * k; g = n - k;
#define G16(k) G4(k) G4(k + 1) G4(k + 2) G4(k + 3)
#define G64(k) G16(k) G16(k + 4) G16(k + 8) G16(k + 12)
int even(int n);
int odd(int n) { G64(1) G64(17) G64(33) G64(49) G64(65) G64(81) G64(97) G64(113) return n > 0 ? even(n - 1) : 0; }
int even(int n) { g = n; return n > 0 ? odd(n - 1) : 1; }

#pragma inline_depth(0)
int deep(int x) { return inner(x) + 3; }
#pragma inline_depth()
