/* An x87 value computed from the arguments before the call and used after it. The callee writes no FP register, so under LTCG the value stays on the x87 stack across the call. */
__declspec(dllexport) double c_x87(int a, double x, double y) { double d = x * y; int r = k_eaxecx(a); return d * r + d; }
__declspec(dllexport) float c_x87f(int a, float x, float y) { float d = x * y; int r = k_eaxecx(a); return d * r + d; }
