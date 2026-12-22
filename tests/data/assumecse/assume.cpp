// Which repeated reads through an accessor stay apart (docs/c2/loadcse.md 9). z2_*: a field of a pointer read from a
// variable; z3_*: one level more, the accessor's argument is itself a load.
struct SYM { char pad[0x20]; unsigned num; };
struct T { void* v; T* next; char q[4]; unsigned char kind; char r[0x28 - 13]; SYM* sym; int d; T* src; };
void g(T*); void h(T*);
#define FI static __forceinline
#define RANGES(E) (((E) >= 0x70 && (E) <= 0x7f) || ((E) >= 0x90 && (E) <= 0x15f))
FI SYM* symI(T* p) { return p->sym; }
FI SYM* symA(T* p) { __assume(p != 0); return p->sym; }              // an assertion in a release build
FI SYM* symQ(T* p) { return p->kind == 1 ? p->sym : 0; }             // the kind checked again in the accessor
FI T* nextI(T* p) { return p->next; }
FI T* nextA(T* p) { __assume(p != 0); return p->next; }

void z2_plain(T* d) { if (d->kind == 1 && RANGES(d->sym->num)) g(d); h(d); }
void z2_inline(T* d) { if (d->kind == 1 && RANGES(symI(d)->num)) g(d); h(d); }
void z2_assume(T* d) { if (d->kind == 1 && RANGES(symA(d)->num)) g(d); h(d); }
void z2_quest(T* d) { if (d->kind == 1 && RANGES(symQ(d)->num)) g(d); h(d); }
// an __assume about something else, after the first read
void z2_other(T* d, int k) { if (symI(d)->num >= 0x70 && (__assume(k != 0), 1) && symI(d)->num <= 0x7f) g(d); h(d); }
void z3_inline(T* t) { if (nextI(t->src) && nextI(t->src)->kind == 1 && RANGES(symI(nextI(t->src))->num)) g(t); h(t); }
void z3_assume(T* t) { if (nextA(t->src) && nextA(t->src)->kind == 1 && RANGES(symA(nextA(t->src))->num)) g(t); h(t); }
