/* c2force `inline` probes (docs/c2/c2force.md "Inline"): one call site per question.
   two      two sites of the tiny add1: c2 inlines both; `inline two add1#2 no` keeps the second a call
   callbig  big is too large for the cost model (v >= 74): `inline callbig big yes` inlines it
   callal   al has _alloca and is too large: `yes` overrides the cost model, then GetInlinee keeps the call (refused
            later: a legality test after the cost model)
   deep     inline_depth(0): inner's site is rejected before the cost model: `yes` is refused (depth)
   callva   va is varargs, never an inline candidate: `yes` is refused (not a candidate)
   callfi   fi is __forceinline: `no` keeps the call (correct code: fi is compiled out of line too)
   nest     inner twice, each inlining add1: sites inner#1, inner#1/add1#1, inner#2, inner#2/add1#1 */
#include <malloc.h>

volatile int g;

static int add1(int x) { return x + 1; }

int big(int x)
{
    g = x; g = x + 1; g = x + 2; g = x + 3; g = x + 4; g = x + 5; g = x + 6; g = x + 7;
    g = x + 8; g = x + 9; g = x + 10; g = x + 11;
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

#pragma inline_depth(0)
int deep(int x) { return inner(x) + 3; }
#pragma inline_depth()
