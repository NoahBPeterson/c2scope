extern "C" int g(int);
extern "C" int h(int,int);
extern "C" int sum(int *p, int n, int k)
{
    int s = 0, i, t = k * 3;
    for (i = 0; i < n; i++) {
        s += p[i] * t;
        if (p[i] > k) s += g(s); else s -= h(i, t);
    }
    return s + t;
}
extern "C" int slots(int a, int b)
{
    char buf[24]; int x = a, y = b; double d = a;
    h((int)buf, (int)&x); g((int)&y); h((int)&d, x);
    return x + y + buf[3];
}
