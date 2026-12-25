int ext(int); int step(int, int); void sink(int);
struct S { int k; int n; S* next; int v[8]; };
void duff_copy(short* to, short* from, int count) {
    int n = (count + 7) / 8;
    switch (count % 8) {
    case 0: do { *to++ = *from++;
    case 7:      *to++ = *from++;
    case 6:      *to++ = *from++;
    case 5:      *to++ = *from++;
    case 4:      *to++ = *from++;
    case 3:      *to++ = *from++;
    case 2:      *to++ = *from++;
    case 1:      *to++ = *from++;
            } while (--n > 0);
    }
}
void duff_calls(int n) {
    int k = (n + 3) / 4;
    switch (n & 3) { case 0: do { sink(0); case 3: sink(3); case 2: sink(2); case 1: sink(1); } while (--k > 0); }
}
int coroutine(S* s) {
    switch (s->k) {
    case 0:
        for (s->n = 0; s->n < 10; s->n++) { s->k = 1; return s->n; case 1:; }
        s->k = 2; return -1;
    case 2: ;
    }
    return -2;
}
int case_in_if(int a, int b) { switch (a) { case 1: if (b > 3) { ext(1); case 2: ext(2); } else { case 3: ext(3); } ext(9); break; case 4: ext(4); } return b; }
int fallthrough(int a, int b) { switch (a) { case 0: b += 3; case 1: b *= 5; case 2: b ^= 7; break; case 3: b -= 9; case 4: b = ext(b); break; default: b = -1; } return b; }
int sparse(int a) { switch (a) { case 5: return ext(1); case 90: return ext(7); case 1000: return ext(3); case 70000: return ext(4); case -8: return ext(5); case 123456: return ext(6); } return 0; }
int byte_table(int a) { switch (a) { case 1: case 4: case 9: case 16: case 25: case 36: return ext(1); case 2: case 3: case 5: case 7: case 11: case 13: return ext(2); case 6: case 10: case 14: case 30: return ext(3); case 40: return ext(4); case 41: return ext(5); case 42: return ext(6);} return -1; }
int nested_switch(int a, int b) { switch (a) { case 0: switch (b) { case 0: return ext(1); case 1: return ext(2); case 2: return ext(3); case 3: return ext(4); case 4: ext(5); } break; case 1: ext(6); break; case 2: ext(7); case 3: ext(8); break; case 4: return 5; } return b; }
int switch_in_loop(int* p, int n) { int r = 0; for (int i = 0; i < n; i++) { switch (p[i]) { case 0: continue; case 1: r += 2; break; case 2: r ^= i; break; case 3: return r; case 4: r = ext(r); break; case 5: r--; } sink(r); } return r; }
int loop_in_switch(int a, int n) { int r = 1; switch (a) { case 0: while (n > 0) { r += ext(n); n--; } break; case 1: do { if (ext(r)) break; r++; } while (r < n); break; case 2: r = 7; break; case 3: for (;;) { if (ext(n)) return n; n++; } } return r; }
int nested_break(int* p, int w, int h) { int f = -1; for (int y = 0; y < h; y++) { for (int x = 0; x < w; x++) { int v = p[y * w + x]; if (v == 0) continue; if (v < 0) break; if (v > 99) { f = y; break; } sink(v); } if (f >= 0) break; } return f; }
int goto_out2(int* p, int w, int h) { int y, x; for (y = 0; y < h; y++) for (x = 0; x < w; x++) if (p[y * w + x] == 7) goto found; return -1; found: sink(x); return y; }
int goto_out3(int a, int b, int c) { for (int i = 0; i < a; i++) for (int j = 0; j < b; j++) for (int k = 0; k < c; k++) { int t = ext(i + j + k); if (t == 1) goto next; if (t == 2) goto done; } next: sink(1); done: return ext(0); }
int retry(int a) { again: int r = ext(a); if (r < 0) { if (r == -4) goto again; if (r == -5) { a++; goto again; } return r; } if (step(r, a)) goto again; return a; }
int irreducible(int a, int n) { if (a) goto mid; top: sink(n); mid: n = step(n, a); if (n > 0) goto top; if (n == -3) goto mid; return n; }
int cleanup(int a) { int h = ext(a), g, r = -1; if (!h) goto e0; g = ext(h); if (!g) goto e1; if (step(g, h)) goto e2; r = 0; e2: sink(g); e1: sink(h); e0: return r; }
int state_machine(const char* s) { int st = 0, n = 0; for (; *s; s++) { switch (st) { case 0: if (*s == '"') st = 1; else if (*s == '/') st = 2; else n++; break; case 1: if (*s == '\\') st = 3; else if (*s == '"') st = 0; break; case 2: st = *s == '*' ? 4 : 0; break; case 3: st = 1; break; case 4: if (*s == '*') st = 5; break; case 5: st = *s == '/' ? 0 : 4; } } return st ? -1 : n; }
int while_two_exits(S* s, int k) { while (s) { if (s->k == k) return s->n; if (s->k > k) break; s = s->next; } sink(k); return 0; }
int do_continue(int n) { int r = 0; do { if (ext(n) == 3) continue; r += n; if (r > 100) break; sink(r); } while (--n); return r; }
int short_circuit(int a, int b, int c) { if ((a && ext(b)) || (c && !ext(a)) || (b > 3 && c < 9)) sink(1); else sink(2); return a && (b || c); }
