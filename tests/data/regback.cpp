// tests/probes/regback.py: the same instructions from two sources. AGAIN reads the pair from memory each time (two small
// accessors of a container); the draft keeps the first word in a variable and forces the second read. One register differs.
struct Range {
    int first, last;
    __forceinline bool empty() const { return first == last; }
    __forceinline int bytes() const { return last - first; }
};
struct Obj { int pad[8]; Range r; };
int use(int);
void begin(int);

int f(Obj* o, Obj* q) {
    begin(q->pad[1]);
#ifdef AGAIN
    if (!o->r.empty())
        return use(o->r.bytes());
#else
    int a = o->r.first;
    if (a != o->r.last)
        return use(*(volatile int*)&o->r.last - a);
#endif
    return 0;
}
