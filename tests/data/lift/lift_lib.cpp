// a small vector of our own (tests/probes/lift_lib.py): its three insertions, for three kinds of element, and a hash table's for two kinds of key. Compiled a second
// time with FAR defined for what the first calls.
#include <string.h>
#include <new>

struct Object { virtual void retain(); virtual void release(); };
struct Link {
    Object* to;
    Link(const Link& o) : to(o.to) { if (to) to->retain(); }
    Link& operator=(const Link& o) {
        Object* const now = o.to;
        Object* const was = to;
        if (now != was) {
            if (now) now->retain();
            to = now;
            if (was) was->release();
        }
        return *this;
    }
};
struct Named { int id, kind; Link link; };                  // a member that counts references
struct Pair { int a, b; };                                  // plain
struct Large { int w[24]; Large(const Large&); Large& operator=(const Large&); ~Large(); };

struct Plain {};
void* __cdecl take(unsigned bytes, const char* who, int, int, const char* file, int line);
void __cdecl give(void* p);
extern const char who[];
extern const char file[];

template <class T> struct Place { T* at; Place() {} };
template <class T> Place<T> __cdecl copy_new(const T* a, const T* b, T* to, Plain);
template <class T> void __cdecl fill_new(T* at, unsigned n, const T* v, Plain);
template <class T> T* __cdecl move_new(T* a, T* b, T* to);
template <class T> T* __cdecl move_up(T* a, T* b, T* end);
template <class T> void __cdecl fill(T* a, T* b, const T* v);
template <class T> void __cdecl copy_to(const T* a, const T* b, T* to);

// a hash table of chained nodes, and its insertion
struct Answer { bool grow; unsigned to; };
struct Policy { float load; Answer __thiscall ask(unsigned buckets, unsigned used, unsigned more); };
template <class T> struct Cell { T value; Cell* next; };
template <class T> struct Placed { Cell<T>* cell; Cell<T>** at; bool made; __forceinline Placed(Cell<T>* c, Cell<T>** a, bool m) : cell(c), at(a), made(m) {} };
struct Pair_key {
    static __forceinline unsigned hash(const Pair& p) { return p.a ^ p.b; }
    static __forceinline bool same(const Pair& p, const Pair& q) { return p.a == q.a && p.b == q.b; }
};
struct Word { const char* text; int count; };
struct Word_same {
    static __forceinline bool same(const Word& p, const Word& q) { return p.text == q.text; }
    static __forceinline unsigned hash(const Word& w)
    {
        const unsigned char* s = (const unsigned char*)w.text;
        unsigned c, h = 5381;
        while ((c = *s++) != 0)
            h = (h * 33) ^ c;
        return h;
    }
};
template <class T, class Key> struct Table {
    int unused;
    Cell<T>** buckets;
    unsigned count, used;
    Policy policy;
    void grow(unsigned to);
    __forceinline Cell<T>* find(Cell<T>* c, const T& v)
    {
        for (; c; c = c->next)
            if (Key::same(v, c->value))
                return c;
        return 0;
    }
    __forceinline Cell<T>* cell(const T& v)
    {
        Cell<T>* const c = (Cell<T>*)take(sizeof(Cell<T>), who, 0, 0, file, 209);
        ::new ((void*)&c->value) T(v);
        c->next = 0;
        return c;
    }
    __forceinline Placed<T> put(const T& v)
    {
        const unsigned h = Key::hash(v);
        unsigned n = h % count;
        Cell<T>* const old = find(buckets[n], v);
        if (old == 0) {
            const Answer a = policy.ask(count, used, 1);
            Cell<T>* const c = cell(v);
            if (a.grow) {
                n = h % a.to;
                grow(a.to);
            }
            c->next = buckets[n];
            buckets[n] = c;
            ++used;
            return Placed<T>(c, buckets + n, true);
        }
        return Placed<T>(old, buckets + n, false);
    }
};

#ifdef FAR
Answer Policy::ask(unsigned b, unsigned u, unsigned m) { Answer a; a.to = b * 2 + 1; a.grow = u + m > b; return a; }
template <class T, class Key> void Table<T, Key>::grow(unsigned to) { count = to; }
template void Table<Pair, Pair_key>::grow(unsigned);
template void Table<Word, Word_same>::grow(unsigned);
const char who[] = "who";
const char file[] = "file";
static char pool[4096];
void* __cdecl take(unsigned bytes, const char*, int, int, const char*, int) { return pool + bytes; }
void __cdecl give(void* p) { *(int*)p = 0; }
void Object::retain() {}
void Object::release() {}
Large::Large(const Large& o) { memcpy(w, o.w, sizeof w); }
Large& Large::operator=(const Large& o) { memcpy(w, o.w, sizeof w); return *this; }
Large::~Large() { w[0] = 0; }
template <class T> Place<T> __cdecl copy_new(const T* a, const T* b, T* to, Plain) { Place<T> p; p.at = to; for (; a != b; ++a, ++p.at) ::new ((void*)p.at) T(*a); return p; }
template <class T> void __cdecl fill_new(T* at, unsigned n, const T* v, Plain) { for (; n; --n, ++at) ::new ((void*)at) T(*v); }
template <class T> T* __cdecl move_new(T* a, T* b, T* to) { for (; a != b; ++a, ++to) ::new ((void*)to) T(*a); return to; }
template <class T> T* __cdecl move_up(T* a, T* b, T* end) { while (b != a) *--end = *--b; return end; }
template <class T> void __cdecl fill(T* a, T* b, const T* v) { for (; a != b; ++a) *a = *v; }
template <class T> void __cdecl copy_to(const T* a, const T* b, T* to) { for (; a != b; ++a, ++to) *to = *a; }
#define ALL(T) template Place<T> __cdecl copy_new(const T*, const T*, T*, Plain); template void __cdecl fill_new(T*, unsigned, const T*, Plain); \
    template T* __cdecl move_new(T*, T*, T*); template T* __cdecl move_up(T*, T*, T*); template void __cdecl fill(T*, T*, const T*); template void __cdecl copy_to(const T*, const T*, T*);
ALL(Named) ALL(Pair) ALL(Large)
#else

template <class T> static __forceinline T* copied(const T* a, const T* b, T* to) { Plain tag; Place<T> p(copy_new(a, b, to, tag)); return p.at; }
template <class T> static __forceinline void filled(T* at, unsigned n, const T* v) { Plain tag; fill_new(at, n, v, tag); }

template <class T> static __forceinline T* moved(T* a, T* b, T* to) { return move_new(a, b, to); }

template <class T> struct Array {
    T* first;
    T* last;
    T* room;
    static __forceinline T* storage(unsigned n) {
        if (n) {
            const unsigned bytes = n * sizeof(T);
            return (T*)take(bytes, who, 0, 0, file, 209);
        }
        return 0;
    }
    __forceinline void put_one(T* at, const T& value) {
        if (last != room) {
            const T* v = &value;
            if (v >= at && v < last)
                ++v;
            ::new ((void*)last) T(*(last - 1));
            move_up(at, last - 1, last);
            *at = *v;
            ++last;
        } else {
            const unsigned had = last - first;
            const unsigned want = had > 0 ? 2 * had : 1;
            T* const now = storage(want);
            T* end = moved(first, at, now);
            ::new ((void*)end) T(value);
            ++end;
            end = moved(at, last, end);
            if (first)
                give(first);
            first = now;
            last = end;
            room = now + want;
        }
    }
    __forceinline void put_range(T* at, const T* a, const T* b) {
        if (a != b) {
            const unsigned n = b - a;
            if (n <= (unsigned)(room - last)) {
                const unsigned behind = last - at;
                T* const end = last;
                if (n < behind) {
                    copied(end - n, end, end);
                    last += n;
                    move_up(at, end - n, end);
                    copy_to(a, b, at);
                } else {
                    const T* const mid = a + behind;
                    copied(mid, b, end);
                    last += n - behind;
                    copied(at, end, last);
                    last += behind;
                    copy_to(a, mid, at);
                }
            } else {
                const unsigned had = last - first;
                const unsigned twice = had > 0 ? 2 * had : 1;
                const unsigned want = twice > had + n ? twice : had + n;
                T* const now = storage(want);
                T* end = moved(first, at, now);
                end = copied(a, b, end);
                end = moved(at, last, end);
                if (first)
                    give(first);
                first = now;
                last = end;
                room = now + want;
            }
        }
    }
    __forceinline void put_many(T* at, unsigned n, const T& value) {
        if (n <= (unsigned)(room - last)) {
            if (n > 0) {
                const T keep = value;
                const unsigned behind = last - at;
                T* const end = last;
                if (n < behind) {
                    copied(end - n, end, end);
                    last += n;
                    move_up(at, end - n, end);
                    fill(at, at + n, &keep);
                } else {
                    filled(end, n - behind, &keep);
                    last += n - behind;
                    copied(at, end, last);
                    last += behind;
                    fill(at, end, &keep);
                }
            }
        } else {
            const unsigned had = last - first;
            const unsigned twice = had > 0 ? 2 * had : 1;
            const unsigned want = twice > had + n ? twice : had + n;
            T* const now = storage(want);
            T* end = moved(first, at, now);
            filled(end, n, &value);
            end = moved(at, last, end + n);
            if (first)
                give(first);
            first = now;
            last = end;
            room = now + want;
        }
    }
};

struct Named_array : Array<Named> { void one(Named* at, const Named& v); void many(Named* at, unsigned n, const Named& v);
    void range(Named* at, const Named* a, const Named* b, Plain); };
struct Pair_array : Array<Pair> { void one(Pair* at, const Pair& v); void many(Pair* at, unsigned n, const Pair& v);
    void range(Pair* at, const Pair* a, const Pair* b, Plain); };
struct Large_array : Array<Large> { void one(Large* at, const Large& v); void many(Large* at, unsigned n, const Large& v);
    void range(Large* at, const Large* a, const Large* b, Plain); };

struct Pair_table : Table<Pair, Pair_key> { Placed<Pair> put(const Pair& v, Plain); };
struct Word_table : Table<Word, Word_same> { Placed<Word> put(const Word& v, Plain); };
Placed<Pair> Pair_table::put(const Pair& v, Plain) { return Table<Pair, Pair_key>::put(v); }
Placed<Word> Word_table::put(const Word& v, Plain) { return Table<Word, Word_same>::put(v); }

void Named_array::one(Named* at, const Named& v) { put_one(at, v); }
void Named_array::many(Named* at, unsigned n, const Named& v) { put_many(at, n, v); }
void Named_array::range(Named* at, const Named* a, const Named* b, Plain) { put_range(at, a, b); }
void Pair_array::one(Pair* at, const Pair& v) { put_one(at, v); }
void Pair_array::many(Pair* at, unsigned n, const Pair& v) { put_many(at, n, v); }
void Pair_array::range(Pair* at, const Pair* a, const Pair* b, Plain) { put_range(at, a, b); }
void Large_array::one(Large* at, const Large& v) { put_one(at, v); }
void Large_array::many(Large* at, unsigned n, const Large& v) { put_many(at, n, v); }
void Large_array::range(Large* at, const Large* a, const Large* b, Plain) { put_range(at, a, b); }
#endif
