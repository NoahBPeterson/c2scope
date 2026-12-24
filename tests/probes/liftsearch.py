"""tools/regionjoin.py and tools/vorder.py: parts of versions joined in one text; the order versions are tried in."""


def liftsearch_probe():
    import regionjoin as R, vorder
    base = "\n".join(["int f(int* p)", "{", "    int t1;", "    int t2;", "    t1 = p[0];", "    g(t1);", "    t2 = p[1];",
                      "    if (t2) {", "        h(t2);", "    }", "    return t1;", "}"])
    two = base.replace("    int t1;\n", "").replace("    t1 = p[0];\n", "").replace("t1", "p[0]").replace("h(t2)", "h(p[1])")
    ps = R.parts(base, two)
    check("regionjoin: the lines that lose t1 are one part, the other place is another",
          sorted(sorted(a0 for a0, _a1, _n in g) for g in ps), [[2, 4, 10], [8]])
    g = next(x for x in ps if x[0][0] == 8)
    check("regionjoin: one part put into the base", R.put(base, g), base.replace("h(t2)", "h(p[1])"))
    check("regionjoin: all parts give the other text", R.put(base, [h for x in ps for h in x]), two)
    check("regionjoin: two parts on the same lines are refused", R.put(base, [(4, 6, ["a"]), (5, 7, ["b"])]), None)
    wrapped = base.replace("    g(t1);", "    if (t1) {").replace("    return t1;", "    }\n    return t1;")
    check("regionjoin: a block opened in one place and closed in another is one part", len(R.parts(base, wrapped)), 1)

    # six instructions; every "version" has some right; a text's code is read off its own lines
    start = "\n".join(["void f()", "{", "    a = 1;", "    b = 2;", "    x();", "    c = 3;", "    d = 4;", "}"])
    v1 = start.replace("a = 1", "a = 10").replace("c = 3", "c = 0")          # right at a, wrong at c
    v2 = start.replace("d = 4", "d = 40").replace("b = 2", "b = 0")          # right at d, wrong at b
    good = ["a = 10", "b = 2", "x()", "c = 3", "d = 40"]

    def look(t):
        bad = frozenset(k for k, w in enumerate(good) if "    %s;" % w not in t.split("\n"))
        return bad, len(bad)
    made = []

    def comp(t):
        made.append(t)
        return dict(status="DIFF" if look(t)[0] else "MATCH")
    sc = dict(status="DIFF")
    got, n, _pool = R.join([(sc, "one", start), (sc, "two", v1), (sc, "three", v2)], comp, look)
    check("regionjoin: two versions each right in one place give the match",
          (got and got[2], n == len(made), n < 12), (start.replace("a = 1", "a = 10").replace("d = 4", "d = 40"), True, True))
    check("regionjoin: the places that differ", R.regions({3, 4, (5, 0), 20, 22}), [(3, 5), (20, 22)])

    keep = vorder._TABLE[0]
    try:
        import collections
        vorder._TABLE[0] = (collections.Counter({"good": 9, "dull": 5}), collections.Counter({"good": 20, "dull": 20, "never": 20}))
        vs = [("a+%s%s" % (t, "+z%d" % k), k) for t in ("never", "dull", "good") for k in range(6)]
        o = vorder.Order(vs, stop=0, steps=(2,))
        out = []
        for n, _k in o.items():
            out.append(n)
            o.tell(n, "same" if "dull" in n else n, 9)
        check("vorder: every version once", sorted(out), sorted(n for n, _k in vs))
        check("vorder: what matched elsewhere comes first, what changes nothing here goes last",
              ("good" in out[0], sum("dull" in n for n in out[-3:]) + sum("never" in n for n in out[-3:]), "dull" in out[-1] or
               "never" in out[-1]), (True, 3, True))
        o = vorder.Order(vs, stop=0.05, steps=(4,))
        check("vorder: it stops when nothing left is worth a compile", any("never" in n for n, _k in o.items()), False)
    finally:
        vorder._TABLE[0] = keep
    t, n = vorder.learn([])
    check("vorder: nothing learned from nothing", (t, n), ({}, 0))
