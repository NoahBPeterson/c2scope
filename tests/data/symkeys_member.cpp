// docs/c2/symkeys.md 8.2: a call's result stored in a member and read back, against the same through a local: one code, other keys
struct L { int count; int x; }; L* get(int); void use(L*); int g(int, int);
struct S { int a; L* head; int n; int member(int k, int* p); int local(int k, int* p); int twice(int k, int* p); int twiceloc(int k, int* p); };
int S::member(int k, int* p) { head = get(k); if (head->count == 0) use(head); return p[n + a] * k; }
int S::local(int k, int* p) { L* h = get(k); head = h; if (h->count == 0) use(head); return p[n + a] * k; }
int S::twice(int k, int* p) { head = get(k); if (head->count == 0) return head->x; return p[n + a] * k; }
int S::twiceloc(int k, int* p) { L* h = get(k); head = h; if (h->count == 0) return h->x; return p[n + a] * k; }
