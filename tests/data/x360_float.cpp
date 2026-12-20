// Float and integer register picks for the Xbox 360 c2 (class 1 = fp0 .. fp31): values kept across calls, a loop,
// a split. tests/run_tests.py x360_tests / x360_6251_tests (rasim check, the float class view).
extern "C" {
float f_ext(float);
int i_ext(int);
float f_dot(const float* a, const float* b, int n) {
    float s = 0.0f;
    for (int i = 0; i < n; i++)
        s += a[i] * b[i];
    return s;
}
float f_keep(float x, float y, int k) {
    float a = f_ext(x);
    float b = f_ext(y + a);
    float c = a * b;
    if (k > 3)
        c += f_ext(c);
    return a + b + c * x;
}
float f_mix(float* p, int n, float lo, float hi) {
    float m = lo;
    int cnt = 0;
    for (int i = 0; i < n; i++) {
        float v = p[i];
        if (v < lo)
            v = lo;
        if (v > hi)
            v = hi;
        if (v > m) {
            m = v;
            cnt = i_ext(cnt + i);
        }
        p[i] = v * 0.5f + m;
    }
    return m + (float)cnt;
}
void f_lerp(float* out, const float* a, const float* b, float t, int n) {
    for (int i = 0; i < n; i++)
        out[i] = a[i] + (b[i] - a[i]) * t;
}
}
