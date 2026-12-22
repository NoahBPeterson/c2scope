#!/usr/bin/env python3
"""Recall and precision of tools/inlinefind.py on generated programs, where the compiler's own output says what was
inlined.  usage: uv run python tests/inlinefind_truth.py [--c2 BUILD] [--seeds N] [--helpers N] [--callers N] [-v]
[--flags '/O2 /Ob2'] [--cc]   (docs/c2/inlinefind.md section 5)

Each program has random small functions (predicates on masks and ranges, field tests, setters, arithmetic, clamps,
loops, float code, calls, functions that call another) declared inline / static / __forceinline / plain, and callers
that use them on members, constants, sums and locals, as values and as conditions. It is compiled twice: with /Ob0
(the library, and which caller calls what) and with /Ob2 (the code searched). A callee called in the first and not in
the second was inlined. A reported candidate is right when it, or a function with the same code reported beside it,
is one of those."""
import argparse, collections, os, random, sys, tempfile
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "tools"))
import c2build
import codeflow as CF
import inlinefind as I

HEAD = """
struct T { int a, b, c, d; float x, y, z, w; T* next; unsigned flags; short s; unsigned char k; int arr[8]; };
extern int ext0(int); extern void ext1(T*, int); extern float ext2(float); extern int g0, g1; extern T gt;
"""
INTS = ("a", "b", "c", "d")
FLTS = ("x", "y", "z", "w")


class Gen:
    def __init__(self, seed, nh, nc):
        self.r = random.Random(seed)
        self.h, self.text = [], [HEAD]
        for n in range(nh):
            self.helper(n)
        for n in range(nh // 2):                           # decoys: the same shapes, never called
            self.helper(n, "z%d")
        for n in range(nc):
            self.caller(n)

    def k(self):
        return self.r.choice((2, 3, 5, 6, 7, 9, 10, 12, 17, 20, 24, 33, 50, 60, 75, 100, 130, 250, 300, 500, 1000, 4000))

    def m(self):
        return self.r.choice(("1", "2", "4", "7", "0x10", "0x1f", "0x30", "0x80", "0x400", "0x1080", "0x20000", "0xff"))

    def helper(self, n, name="h%d"):
        r, k, m = self.r, self.k, self.m
        f = lambda: r.choice(INTS)
        g = lambda: r.choice(FLTS)
        kind = r.choice(("range", "chain", "arith", "set", "float", "loop", "clamp", "map", "call", "get", "nest", "bits", "fset"))
        name, ps, ret = name % n, "int v", "int"
        if kind == "range":
            a = r.randrange(1, 5)
            mm = r.choice((7, 15, 31, 63))
            body = "return ((v & %d) >= %d && (v & %d) < %d) || v == %d;" % (mm, a, mm, a + r.randrange(2, 6), k())
        elif kind == "chain":
            ps = "T* p"
            body = "if (!p) return 0; if (p->flags & %s) return 0; %sreturn p->%s > %d;" % (
                m(), r.choice(("", "if (p->%s == %d) return 1; " % (f(), k()))), f(), k())
        elif kind == "arith":
            ps = "int v, int u"
            body = "return ((v * %d + u) >> %d) ^ (u & %s);" % (k(), r.randrange(1, 6), m())
        elif kind == "set":
            ps, ret = "T* p, int v", "void"
            body = "p->%s = v; p->%s = %d; p->flags |= %s;%s" % (f(), f(), k(), m(), r.choice(("", " p->next = 0;")))
        elif kind == "float":
            ps, ret = "T* p, T* q", "float"
            a, b = r.sample(FLTS, 2)
            body = "float d = p->%s - q->%s; float e = p->%s - q->%s; return d * d + e * e * %d.5f;" % (a, a, b, b, r.randrange(1, 9))
        elif kind == "loop":
            ps = "T* p, int v"
            body = "int s = %d; for (int i = 0; i < 8; i++) if (p->arr[i] > v) s += p->arr[i]; return s;" % r.randrange(0, 9)
        elif kind == "clamp":
            lo = r.randrange(0, 9)
            body = "if (v < %d) return %d; if (v > %d) return %d; return v;" % (lo, lo, lo + k(), lo + k())
        elif kind == "map":
            body = "if (v == %d) return %d; if (v == %d) return %d; if (v < %d) return %d; return %d;" % tuple(k() for _ in range(7))
        elif kind == "call":
            ps = "T* p"
            body = "p->%s = ext0(p->%s + %d); if (p->%s > %d) ext1(p, %d); return p->%s;" % (f(), f(), k(), f(), k(), k(), f())
        elif kind == "get":
            ps = "T* p"
            body = r.choice(("return p->%s;" % f(), "return p->%s ? 1 : 0;" % f(), "return p ? p->%s : 0;" % f()))
        elif kind == "nest" and any(x[1] == "int v" for x in self.h):
            o = r.choice([x for x in self.h if x[1] == "int v"])
            ps = "T* p"
            body = "if (p->flags & %s) return %d; return %s(p->%s) + %d;" % (m(), k(), o[0], f(), k())
        elif kind == "fset":
            ps, ret = "T* p, float t", "void"
            a, b = r.sample(FLTS, 2)
            body = "p->%s += t * %d.25f; p->%s = p->%s * t;" % (a, r.randrange(1, 9), b, a)
        else:
            body = "return ((v >> %d) & %s) != 0 && (v & %s) == %s;" % (r.randrange(1, 9), m(), "0x3000", "0x1000")
        decl = r.choice(("inline", "static", "__forceinline", "__forceinline", "inline", ""))
        if name[0] == "z":
            decl = ""
        else:
            self.h.append((name, ps, ret, kind))
        self.text.append("%s %s %s(%s) { %s }" % (decl, ret, name, ps, body))

    def arg(self, p, alone=False):
        r = self.r
        if alone and p == "int v":                         # a constant alone would leave nothing of the function
            return r.choice(("n", "p->a", "q->b", "n + %d" % self.k(), "g0", "p->arr[n]", "q->next->c", "p->c"))
        if p.startswith("T*"):
            return r.choice(("p", "q", "p->next", "&gt", "&loc"))
        if p.startswith("float"):
            return r.choice(("f", "p->x", "2.5f", "q->y * f"))
        return r.choice(("n", "p->a", "q->b", "n + %d" % self.k(), "%d" % self.k(), "g0", "p->arr[n]", "q->next->c", "p->c"))

    def caller(self, n):
        r = self.r
        out = ["int c%d(T* p, T* q, int n, float f) {" % n, "    int s = 0; T loc; loc.a = n; loc.b = g1; loc.c = 3; loc.d = q->d; "
               "loc.x = f; loc.y = p->y; loc.z = 1.0f; loc.w = q->w; loc.flags = p->flags; loc.next = q; loc.arr[0] = n;"]
        for _ in range(r.randrange(2, 6)):
            h = r.choice(self.h)
            call = "%s(%s)" % (h[0], ", ".join(self.arg(x.strip(), "," not in h[1]) for x in h[1].split(",")))
            form = r.randrange(6)
            if h[2] == "void":
                st = call + ";"
            elif h[2] == "float":
                st = r.choice(("f += %s;" % call, "if (%s < f) s += %d;" % (call, self.k()), "p->x = %s;" % call))
            else:
                st = ("s += %s;" % call, "if (%s) s ^= %d; else ext1(q, s);" % (call, self.k()), "p->%s = %s;" % (r.choice(INTS), call),
                      "if (!%s) return s;" % call, "while (%s > n) { n = ext0(n); }" % call, "ext1(p, %s);" % call)[form]
            out.append("    " + st)
            out.append("    " + r.choice(("s += p->%s;" % r.choice(INTS), "if (n > %d) s -= q->%s;" % (self.k(), r.choice(INTS)),
                                          "ext1(&loc, s);", "g1 = s;", "f = ext2(f);", "{ for (int i = 0; i < n; i++) s += q->arr[i]; }")))
        out += ["    ext1(&loc, (int)f); return s;", "}"]
        self.text.append("\n".join(out))


class ObjStats:
    """What Finder needs of an index, from the functions of an object instead of an image."""

    def __init__(self, fns, arch):
        self.count, self.total, self.feat, self.at, self.rows, self.by_va = collections.Counter(), collections.Counter(), {}, {}, [], {}
        self.fns, self.pop = fns, {}
        self.img = None
        for n, s in fns.items():
            fs = [x for ev, v, t, _p, _s in s.blocks.values() for x in I.features(ev, v, t)]
            self.count.update(fs)
            self.feat[n] = frozenset(x for x in fs if x[0] != "op")
        for (c, _k), n in self.count.items():
            self.total[c] += n
    bits = I.Index.bits

    def slim(self, n):
        return self.fns[n]


def calls(o, n):
    out = collections.Counter()
    for i in o.insns(n).values():
        if i.mn in ("call", "jmp") and i.ops and i.ops[0][0] == "i" and i.ops[0][1] and i.ops[0][1][:2] == ("a", "sym"):
            out[i.ops[0][1][2]] += 1
    return out


def inlined(o0, o2, n):
    """Counter of the functions inlined in n: called in the /Ob0 object (through inlined ones too), not called in /Ob2's."""
    left, out, todo = calls(o2, n) if n in o2.fns else collections.Counter(), collections.Counter(), collections.Counter(calls(o0, n))
    for _ in range(6):
        nxt = collections.Counter()
        for c, k in todo.items():
            gone = k - min(k, left[c])
            left[c] -= k - gone
            if gone > 0 and c in o0.fns:
                out[c] += gone
                for d, m in calls(o0, c).items():
                    nxt[d] += m * gone
        todo = nxt
    return out


def program(seed, nh, nc, flags, tmp):
    src = os.path.join(tmp, "if_%d.cpp" % seed)
    open(src, "w").write("\n".join(Gen(seed, nh, nc).text) + "\n")
    out = []
    for ob in ("/Ob0", "/Ob2"):
        o, err = I.compile_unit(src, flags + [ob], tmp, True)
        if not o:
            raise SystemExit(err)
        out.append(o)
    return src, out[0], out[1]


def project(a):
    """The same on a real image: a corpus (tools/corpus.py: {va, size, sym, src, status}) whose matched rows show what is
    inlined. The unit's /Ob0 object says which functions the source calls, the original which calls are left."""
    import json, random as R
    rows = [json.loads(x) for x in open(a.corpus)]
    head, rows = rows[0], [r for r in rows[1:] if r.get("sym") and r.get("src")]
    ix = I.Index(a.image, a.corpus)
    lib = I.Lib.load(a.lib)
    va_of = {r["sym"]: int(r["va"], 16) for r in rows}
    name_at = {v: k for k, v in va_of.items()}
    size = lib.sizes
    finders = [(k, I.Finder(ix, [lib] if k != "image" else [], 300, k != "project", a.min_evidence, names=I.read_names(a.names))) for k in a.sources.split(",")]
    todo = [r for r in rows if r["status"] == "matched" and r["size"] >= 60]
    R.Random(a.first).shuffle(todo)
    log = []
    objs, res, n = {}, {k: [collections.defaultdict(collections.Counter), collections.defaultdict(collections.Counter)] for k, _f in finders}, 0
    inl = {r["sym"]: r for r in rows}
    for r in todo:
        if n >= a.sample:
            break
        src = r["src"]
        if src not in objs:
            args = (r.get("flags", head["flags"]) + " " + " ".join(head["src_inc"])).split()
            import ccache
            k = ccache.key(src, ["/nologo", "/c"] + args + ["/Ob0"], ("inlinefind", c2build.name()))
            d = ccache.get(k)
            objs[src] = CF.Obj(os.path.join(d, "o.obj")) if d and os.path.exists(os.path.join(d, "o.obj")) else None
        o0 = objs[src]
        if o0 is None or r["sym"] not in o0.fns:
            continue
        va = int(r["va"], 16)
        f = ix.slim(va)
        left, unknown = collections.Counter(), 0
        for ev, _v, _t, _p, _s in f.blocks.values():
            for e in ev:
                if e[0] == "call" and CF.is_c(e[1]):
                    left[e[1][1]] += 1
        truth, maybe, work = collections.Counter(), set(), collections.Counter(calls(o0, r["sym"]))
        spare = sum(k for v, k in left.items() if v not in name_at)
        for _ in range(6):
            nxt = collections.Counter()
            for c, k in work.items():
                v = va_of.get(c)
                stay = min(k, left[v]) if v else 0
                if v:
                    left[v] -= stay
                elif spare:                                # an unnamed callee is left in the original: it may be this one
                    maybe.add(c)
                if k > stay:
                    if not (v is None and spare):
                        truth[c] += k - stay
                    if c in o0.fns:
                        for d, m in calls(o0, c).items():
                            nxt[d] += m * (k - stay)
            work = nxt
        n += 1
        code = lambda c: size.get(c, r["size"] if c not in inl else inl[c]["size"])
        for key, fd in finders:
            st, byc = res[key]
            ins = CF.image_insns(ix.img, va, r["size"])
            c = I.Caller(CF.analyse(ins, va, ix.img.arch, ix.img, ix.pop.get), r["sym"], va, r["size"], ins)
            hits = fd.find(c.slim, va, r["sym"], 0, None, c)
            by_name = collections.defaultdict(list)
            for h in fd.helpers:
                for m in [h.name] + [z.name for z in h.same]:
                    if m in truth:
                        by_name[m].append(h)
            loose = I.Search(ix.bits, ix.img, 3.0, 0.5, 0.5, 3.0)
            loose.m.resolve = fd.by_name.get
            left_, got = collections.Counter(truth), collections.Counter()
            bin_ = lambda m: next(b for b in BINS if b[0] <= code(m) <= b[1])
            for x in hits:
                gs = [x.h] + x.h.same + [z for y in x.also for z in [y.h] + y.h.same]
                names = [g.name for g in gs]
                cf = I.confidence(x.evidence, x.w.ratio, c.result(x.w)[1], c.twin(x.w))
                ok = next((m for m in names if left_[m] > 0), None)
                dup = ok is None and any(m in truth for m in names)
                b = bin_(ok) if ok else next(b for b in BINS if b[0] <= x.h.size <= b[1])
                other = None
                if ok is None and not dup:                 # the code of a function the source calls, under another name
                    for m in truth:
                        for g in by_name.get(m, ()):
                            if other is None and any(y.w.at & x.w.at for y in loose.place(g, c.slim, True)):
                                other = m
                if other:
                    st[b]["reported"] += 1
                    st[b]["other"] += 1
                    byc[cf]["reported"] += 1
                    byc[cf]["other"] += 1
                elif ok is None and not dup and any(m in maybe for m in names):
                    st[b]["unsure"] += 1
                    continue
                if not other:
                    st[b]["reported"] += 1
                    byc[cf]["reported"] += 1
                if a.log:
                    log.append(json.dumps(dict(src=key, va=r["va"], caller=r["sym"], helper=x.h.name, hva=x.h.va, size=x.h.size, kind=x.kind, clash=c.result(x.w)[1],
                                               ev=round(x.evidence, 1), bits=round(x.w.bits, 1), ratio=round(x.w.ratio, 3), right=bool(ok or dup), other=other, heads=len(x.h.heads()),
                                               ranges=c.ranges(x.w), also=names[1:], n=len(x.w.at))))
                if ok or dup:
                    st[b]["right"] += 1
                    byc[cf]["right"] += 1
                    if ok:
                        left_[ok] -= 1
                        got[ok] += 1
                        for h in x.h.spliced:
                            if left_[h] > 0:
                                left_[h] -= 1
                                got[h] += 1
                elif a.v and not other:
                    print("WRONG", key, r["va"], r["sym"][:50], "|", x.h.name[:60], "%x" % (x.h.va or 0), x.h.size, x.kind, round(x.evidence, 1),
                          round(x.w.ratio, 2), cf, ["%x-%x" % t for t in c.ranges(x.w)][:3], "truth", [I.undecorate(m)[:30] for m in truth][:8])
            for m, k in truth.items():
                if m not in size and m not in inl:
                    continue
                st[bin_(m)]["known"] += 1
                st[bin_(m)]["found"] += got[m] > 0
                if a.v and not got[m] and code(m) > 15:
                    print("MISSED", key, r["va"], r["sym"][:40], "|", m[:70], code(m), "%d of %d" % (got[m], k))
    if a.log:
        open(a.log, "w").write("\n".join(log) + "\n")
    if not n:
        sys.exit("no matched function was checked: no /Ob0 object of a unit in the cache for build %s (--c2? run inlinefind.py lib first)" % c2build.name())
    for key, fd in finders:
        print("\n%s: %d matched functions, candidates from %s (%d searched, %d too generic)" % (
            os.path.basename(a.image), n, dict(image="the image", project="the project's units", both="both").get(key, key),
            fd.considered - fd.generic, fd.generic))
        table(*res[key])
        u = sum(c["unsure"] for c in res[key][0].values())
        if u:
            print("  %d more reports where the original still calls an unnamed function that may be the candidate (not counted)" % u)


BINS = ((0, 15), (16, 25), (26, 40), (41, 60), (61, 100), (101, 1000))


def measure(paths, verbose=False, min_evidence=14.0, conf=None):
    """Counters by size bin: known, found, reported, right; and by confidence."""
    st, byc = collections.defaultdict(collections.Counter), collections.defaultdict(collections.Counter)
    for src, p0, p2 in paths:
        o0, o2 = CF.Obj(p0), CF.Obj(p2)
        lib = I.make_lib([p0], 300)
        fns = {}
        for n in o2.fns:
            a = CF.analyse(o2.insns(n), 0, o2.arch, None, None, o2.data)
            fns[n] = a
        ix = ObjStats({n: CF.Slim(a, o2.fns[n][2]) for n, a in fns.items()}, o2.arch)
        lib.fns = {n: r for n, r in lib.fns.items() if not n.startswith("?c")}
        fd = I.Finder(ix, [lib], 300, False, min_evidence)
        size = lib.sizes
        bin_ = lambda n: next(b for b in BINS if b[0] <= size.get(n, 0) <= b[1])
        for n in o2.fns:
            if not n.startswith("?c"):
                continue
            truth = inlined(o0, o2, n)
            ins = o2.insns(n)
            c = I.Caller(fns[n], n, 0, o2.fns[n][2], ins)
            hits = fd.find(c.slim, None, n, 0, None, c)
            left = collections.Counter(truth)
            got = collections.Counter()
            for x in hits:
                names = [x.h.name] + [g.name for g in x.h.same] + [z.name for y in x.also for z in [y.h] + y.h.same]
                _t, clash = c.result(x.w)
                cf = I.confidence(x.evidence, x.w.ratio, clash, c.twin(x.w))
                ok = next((m for m in names if left[m] > 0), None)
                dup = ok is None and any(m in truth for m in names)
                b = bin_(ok or x.h.name)
                st[b]["reported"] += 1
                byc[cf]["reported"] += 1
                # a nested callee's own copy inside its caller's copy is explained by the larger one
                if ok:
                    left[ok] -= 1
                    got[ok] += 1
                    st[b]["right"] += 1
                    byc[cf]["right"] += 1
                    for h in x.h.spliced:
                        if left[h] > 0:
                            left[h] -= 1
                            got[h] += 1
                elif dup:                                  # a loop's condition is compiled twice, a return duplicated
                    st[b]["right"] += 1
                    byc[cf]["right"] += 1
                    st[b]["again"] += 1
                elif verbose:
                    print("WRONG", os.path.basename(src), n, x.h.name, x.kind, round(x.evidence, 1), round(x.w.ratio, 2), cf,
                          c.ranges(x.w), dict(truth))
            for m, k in truth.items():
                if m not in size:
                    continue
                st[bin_(m)]["known"] += 1                 # per caller and callee: /Ob0 calls it twice for a `while`
                st[bin_(m)]["found"] += got[m] > 0
                if verbose and not got[m]:
                    g = any(h.name == m or any(z.name == m for z in h.same) for h in fd.helpers)
                    print("MISSED", os.path.basename(src), n, m, size[m], "%d of %d" % (got[m], k), "" if g else "(too generic)")
    return st, byc


def table(st, byc):
    print("%-12s %6s %6s %7s | %8s %6s %9s" % ("size", "known", "found", "recall", "reported", "right", "precision"))
    tot = collections.Counter()
    for b in BINS:
        c = st[b]
        tot.update(c)
        if c:
            print(row("%d-%s" % (b[0], b[1] if b[1] < 1000 else ""), c))
    print(row("all", tot))
    for k in ("high", "medium", "low"):
        c = byc[k]
        if c["reported"]:
            print("  confidence %-7s %5d reported, %5d right (%.1f%%)%s" % (k, c["reported"], c["right"], 100.0 * c["right"] / c["reported"],
                  ", %d under another function's name" % c["other"] if c["other"] else ""))
    return tot


def row(name, c):
    p = lambda a, b: "%6.1f%%" % (100.0 * a / b) if b else "     -"
    return "%-12s %6d %6d %7s | %8d %6d %9s" % (name, c["known"], c["found"], p(c["found"], c["known"]), c["reported"], c["right"],
                                              p(c["right"], c["reported"]))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, default=4)
    ap.add_argument("--first", type=int, default=1)
    ap.add_argument("--helpers", type=int, default=30)
    ap.add_argument("--callers", type=int, default=40)
    ap.add_argument("--flags", default="/TP /MT /Gy /O2")
    ap.add_argument("-v", action="store_true")
    ap.add_argument("--corpus", help="a project's corpus (tools/corpus.py) instead of generated programs")
    ap.add_argument("--image")
    ap.add_argument("--lib", help="its library (inlinefind.py lib)")
    ap.add_argument("--names", action="append", default=[])
    ap.add_argument("--log", help="write every report as a JSON line")
    ap.add_argument("--sample", type=int, default=300)
    ap.add_argument("--sources", default="image,project,both")
    ap.add_argument("--min-evidence", type=float, default=14.0)
    a = ap.parse_args()
    if a.corpus:
        project(a)
        sys.exit(0)
    tmp = os.path.join(I.WORK, "truth_" + c2build.name())
    os.makedirs(tmp, exist_ok=True)
    paths = [program(s, a.helpers, a.callers, a.flags.split(), tmp) for s in range(a.first, a.first + a.seeds)]
    print("cl %s, %s: %d programs" % (c2build.name(), a.flags, a.seeds))
    table(*measure(paths, a.v, a.min_evidence))
