/* docs/guides/scarface.md example 5: two locals of the function's own scope in one stack slot (cl 13.10, /O2). */
int get(int);
void use(int);
void take(int *);
int plain(int n)            /* a and e are never live together and no address leaves: one slot */
{
    int a = get(1), b = get(2), c = get(3), d = get(4), k = get(5);
    use(a + b + c + d + k); use(a);
    int e = get(6);
    use(b + c + d + k + e); use(b); use(c); use(d); use(k); use(e); use(b + c + d + k + e);
    return 0;
}
int address(int n)          /* the addresses leave: each lives over the whole scope, two slots */
{
    int a = get(1); take(&a);
    int e = get(6); take(&e);
    return 0;
}
