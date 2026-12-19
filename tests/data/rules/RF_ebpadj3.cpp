// frame.md 4.9: TryEbpAdjust variants for the model (tools/c2slots.py ebp_adjust): T just above 128, hot arrays that
// straddle the disp8 window, hot parameters, two /GS buffers, a function with SEH, one with C++ EH, and an EBP frame
// with few uses. Compile /O1 (with and without /GS) and /O2 /EHsc; trace with
//   c2trace.py slots RF_ebpadj3.cpp --func @@ --all --export SNAP.json -- /O1 /GS /EHsc
void ext(void*);
int exti(int);
struct D { D(); ~D(); int v; };

int t132(int n)            // T = 132: 124-byte array + 2 hot ints (the third shares n's home)
{
    int a[31], x = exti(n), y = exti(x), z = exti(y);
    ext(a); ext(&x); ext(&y); ext(&z);
    return x + y + z + a[n] + exti(x) + exti(y) + exti(z);
}
int mid(int n)             // two 100-byte arrays with many uses: the second straddles the window
{
    int a[25], b[25], x = exti(n);
    ext(a); ext(b); ext(&x);
    return a[n] + a[n + 1] + a[n + 2] + a[3] + b[n] + b[1] + b[2] + b[3] + b[4] + b[5] + x + exti(x);
}
int prm(int p0, int p1, int p2, int p3, int p4, int p5, int p6, int p7)    // hot parameters, a cold 256-byte array
{
    int a[64];
    ext(a);
    return exti(p0 + p1) + exti(p2 + p3) + exti(p4 + p5) + exti(p6 + p7) + a[p0] + exti(p1 * p2) + exti(p3 * p4)
           + exti(p5 * p6) + exti(p7 * p0) + p1 + p2 + p3 + p4 + p5 + p6 + p7;
}
int gs2(int n)             // two char buffers (GS) and two hot ints
{
    char a[100], b[300];
    int x = exti(n), y = exti(x);
    ext(a); ext(b); ext(&x); ext(&y);
    return a[n] + b[n] + x + y + exti(x) + exti(y) + exti(x + y);
}
int seh(int n)             // SEH frame with a big array
{
    int a[60], x = exti(n), y = exti(x);
    __try {
        ext(a); ext(&x); ext(&y);
    } __except (1) {
        x = 0;
    }
    return x + y + a[n] + exti(x) + exti(y);
}
int eh(int n)              // C++ EH (an object with a destructor) with a big array
{
    D d;
    int a[60], x = exti(n), y = exti(x);
    ext(a); ext(&x); ext(&y); ext(&d);
    return x + y + a[n] + d.v + exti(x) + exti(y);
}
int ehgs(int n)            // C++ EH and a /GS buffer
{
    D d;
    char b[200];
    int x = exti(n), y = exti(x);
    ext(b); ext(&x); ext(&y); ext(&d);
    return x + y + b[n] + d.v + exti(x) + exti(y);
}
int cold(int n)            // a 300-byte array and one cold int: little to gain
{
    int a[75], x = exti(n);
    ext(a); ext(&x);
    return a[n] + x;
}
