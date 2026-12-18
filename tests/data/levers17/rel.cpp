#include <intrin.h>
struct O { virtual void Kill(); volatile long rc; int v; };
int F(int); int G(int);
int Rel(O *o, int a) {
    int s = F(a) + G(a);
    int t = s * 3;
    if (_InterlockedDecrement(&o->rc) == 0) o->Kill();
    t += a;
    if (t > 9) return t;
    o->v = t;
    return s;
}
