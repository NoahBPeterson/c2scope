// tests/data/sumorder: three expansions of a helper that turns a vector (own source, for tools/sumorder.py)
struct V { float x, y, z; };
struct M { V a, pad, b, c; };
struct Rec { int id; V p, q; };
struct List { Rec* first; Rec* last; Rec* begin() { return first; } Rec& operator[](int i) { return first[i]; } };

inline V turn(const M& m, const V& p)
{
    V r;
    r.x = m.a.x * p.x + m.b.x * p.y + m.c.x * p.z;
    r.y = m.a.y * p.x + m.b.y * p.y + m.c.y * p.z;
    r.z = m.a.z * p.x + m.b.z * p.y + m.c.z * p.z;
    return r;
}

struct Shape {
    List recs;
    void turn_all(const M& m, int n);
};

void Shape::turn_all(const M& m, int n)
{
    for (int i = 0; i < n; i++) {
        recs[i].p = turn(m, recs[i].p);
        recs[i].q = turn(m, recs[i].q);
        recs[i].p = turn(m, recs[i].q);
    }
}
