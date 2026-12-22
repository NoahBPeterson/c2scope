// tools/inlinefind.py: one small predicate inlined twice in a function, once kept in a frame slot or register across the
// other, once compared at once; a getter that is in every program; a setter; a predicate that is not used here.
struct Zone { int id, kind; float x, y; Zone* next; unsigned marks; int level; };
extern int touch(Zone*, int);
extern int total;

inline int is_wet(unsigned m) { return ((m & 15) >= 3 && (m & 15) < 9) || m == 21; }
inline int is_dry(unsigned m) { return ((m & 15) >= 4 && (m & 15) < 11) || m == 37; }
inline int kind_of(Zone* z) { return z->kind; }
inline void mark_zone(Zone* z, int by) { z->level = by * 37 + 1201; z->marks |= 0x2400; }

int pair_up(Zone* a, Zone* b, int n)
{
    int found = 0;
    while (a) {
        touch(a, n);
        if ((is_wet(a->marks) != 0) == (is_wet(b->marks) != 0) && kind_of(a) != n) {
            found += touch(b, found);
            mark_zone(b, found);
        }
        a = a->next;
    }
    return found;
}

int all_dry(Zone* z) { return z ? is_dry(z->marks) + touch(z, 0) : 0; }
