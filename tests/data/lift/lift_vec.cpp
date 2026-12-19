// 4-float vectors (docs/c2/lift2il.md "Vectors"), compiled /O2 /arch:SSE /fp:fast /GS-
#include <xmmintrin.h>
void v_scale(__m128* o, const __m128* a, float f) { *o = _mm_add_ps(_mm_mul_ps(_mm_set_ps1(f), a[0]), a[1]); }
void v_set(__m128* o, const float* a) { *o = _mm_set_ps(a[3], a[2], a[1], a[0]); }
void v_perp(__m128* o, const __m128* a) { *o = _mm_shuffle_ps(a[0], a[1], 0x1b); }
