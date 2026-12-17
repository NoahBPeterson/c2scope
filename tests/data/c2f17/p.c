/* block layout (docs/c2/c2force.md "Layout"): the source of the profiled build it is compared with */
#include <stdio.h>
__declspec(noinline) int classify(int x, int *err) {
    int r = 0;
    if (x < 0) { *err = 1; printf("neg %d\n", x); r = -1; }
    else if (x % 3 == 0) r = x * 5 + 1;
    else if (x > 100000) { *err = 2; printf("big %d\n", x); r = x / 7; }
    else r = x ^ 0x55;
    return r + *err;
}
__declspec(noinline) int hot(const int *p, int n) {
    int i, s = 0;
    for (i = 0; i < n; i++) { if (p[i] == 77) { printf("rare\n"); s -= 9; } else s += p[i] * 3; }
    return s;
}
int main(int c, char **v) {
    int a[256], i, e = 0, s = 0;
    for (i = 0; i < 256; i++) a[i] = i & 63;
    a[9] = 77;
    for (i = 0; i < c * 5; i++) s += classify(i * 30011 - 40000, &e) + hot(a, 256);
    printf("%d %d\n", s, e); return 0;
}
