// tests/data/addr86 (addrwhy.py, docs/c2/symkeys.md 14.3): a scaled index (RegAssign's picks), a lea and a folded add (the sort)
struct Arr { int* data; unsigned count; };
struct Holder { char pad[16]; Arr* arr; };
void use(int);
int f1(Holder* h, unsigned short i, char* p, int j, int k)
{
    int r = h->arr->data[i];
    use(r);
    char c = p[j + k];
    use(c);
    char d = p[j];
    return d + r;
}
int f2(int* p, int n, int* q, int k)
{
    int s = 0;
    for (int i = 0; i < n; ++i) {
        s += p[i];
        use(p[k + i]);
    }
    return s + q[k];
}
