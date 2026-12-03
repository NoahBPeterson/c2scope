/* c2force run-time check for inline64.c (x64): the forced build must print what the unforced one prints */
#include <stdio.h>
extern volatile int g;
int two(int x);
int callbig(int x);
int callal(int n);
int callva(int n);
int callfi(int x);
int nest(int x);
int odd(int n);
int even(int n);
int deep(int x);

int main(void)
{
    int x;
    for (x = -3; x <= 6; x++) {
        printf("two %d -> %d\n", x, two(x));
        printf("callbig %d -> %d g %d\n", x, callbig(x), g);
        printf("callal %d -> %d g %d\n", x + 3, callal(x + 3), g);
        printf("callva %d -> %d\n", x, callva(x));
        printf("callfi %d -> %d\n", x, callfi(x));
        printf("nest %d -> %d\n", x, nest(x));
        printf("odd %d -> %d even %d g %d\n", x, odd(x), even(x), g);
        printf("deep %d -> %d\n", x, deep(x));
    }
    return 0;
}
