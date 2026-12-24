// Values whose form in the source shows in the code (tests/probes/lift_valform.py; tools/valform.py). Invented code.
struct Node { int a[8]; unsigned char kind; short h[4]; __int64 when; };
int byte_in_test(Node* n) { int k = n->kind; if (k == 4) return 7; return n->a[1]; }
int one_range(Node* n) { if (n->a[2] >= 21 && n->a[2] <= 23) return n->a[0]; return 1; }
void half_copy(Node* n, Node* m) { n->h[1] = m->h[2]; n->a[3] = 5; }
int high_half(Node* n) { __int64 t = n->when; n->a[0] = (int)t; n->a[1] = (int)((unsigned __int64)t >> 32); return 1; }
