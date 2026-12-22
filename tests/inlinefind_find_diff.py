#!/usr/bin/env python3
"""The Rust search of tools/inlinefind.py against the Python one, on the same analysed functions: candidates kept, bits,
hits, bindings, work counts.
usage: uv run python tests/inlinefind_find_diff.py programs [--c2 BUILD] [--first N] [--seeds N]     generated programs
       uv run python tests/inlinefind_find_diff.py scans PYTHON.jsonl RUST.jsonl
       uv run python tests/inlinefind_find_diff.py image EXE LIST LIB [--names FILE] [--vas A,B|--every N [--at K]]
"""
import argparse, collections, json, os, subprocess, sys, time
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(HERE, "tools"), os.path.join(HERE, "tests")]
import c2build
import codeflow as CF
import inlinefind as I
import inlinefind_truth as T

BIN = os.path.join(HERE, "tools", "c2rs", "target", "release", "c2scope")


slim = I.slim_json


def head(count, names, data, img):
    return dict(count=[[c, k, n] for (c, k), n in count.items()], names=names, data={k: v.hex() for k, v in data.items()},
                base=img.base if img else 0, end=img.end if img else 0,
                parts=[[lo, hi, raw.hex()] for lo, hi, raw in img.parts] if img else [])


def rows(ix, libs, max_size=300):
    """What Finder.collect takes, in its order: (json row)."""
    if ix.img is not None:
        for va, size, name in ix.rows:
            if 5 < size <= max_size and va in ix.at:
                yield dict(src="image", name=getattr(ix, "known", {}).get(va) or name or "FUN_%08x" % va, va=va, size=size, spliced=[], slim=slim(ix.slim(va, False)))
    for lib in libs:
        import re
        for n, r in lib.functions():
            if r["size"] > max_size or r["size"] <= 5 or re.match(r"\?\?_[EGC]|_?_\$E|\$E|_main$|_WinMain", n):
                continue
            for s, inner in ((r["raw"], ()), (r["whole"], r["spliced"])):
                if s is not None:
                    yield dict(src="project", name=n, va=ix_name(ix, n), size=r["size"], spliced=list(inner), slim=slim(s))


def ix_name(ix, n):
    return getattr(ix, "names_", {}).get(n)


def cand_text(fd):
    return ["candidates %d %d %d" % (len(fd.helpers), fd.considered, fd.generic)] + \
        ["H %s %s %s %s %d" % (h.name, num(sum(h.full.values())), num(h.fbits), num(h.solid), len(h.same)) for h in fd.helpers]


def num(x):
    """A float as Rust prints it."""
    x = float(x)
    return str(int(x)) if x == int(x) and abs(x) < 1e16 else repr(x)


def hits_text(fd, name, hits):
    m = fd.search.m
    out = ["F %s work %d limited %s cut %d hits %d" % (name, m.work, "None" if fd.limited is None else "Some((%d, %d))" % fd.limited,
                                                        fd.cut_short, len(hits))]
    for x in hits:
        w = x.w
        s = sorted("%r=%r" % (v, c) for v, c in w.s.items() if v[0] == "a" and "?mem" not in repr(v))
        miss = [("e%d.%d" % i[1:]) if i[0] == "e" else "%s%d" % i for i in w.missing]
        out.append("  %s %s %s %s %s %s %s %s [%s] %s" % (
            x.h.name, "true" if x.kind != "first" else "false", num(x.evidence), num(w.bits), num(w.ratio), num(w.total),
            sorted(w.at), " ".join(s), ", ".join('"%s"' % y.h.name for y in x.also), ",".join(miss)))
    return out


def compare(want, path, what):
    r = subprocess.run([BIN, "inlinefind-dump", "find", path], capture_output=True, text=True)
    got = r.stdout.splitlines()
    if r.returncode:
        print(r.stderr[:2000])
    bad = [(n, a, b) for n, (a, b) in enumerate(zip(want, got)) if a != b]
    print("%s: %d lines, %d differ%s" % (what, len(want), len(bad), "" if len(want) == len(got) else "; Rust printed %d" % len(got)))
    for n, a, b in bad[:4]:
        print("  line %d\n   python %s\n   rust   %s" % (n, a[:700], b[:700]))
    return len(bad) + (len(want) != len(got))


def programs(a):
    tmp = os.path.join(I.WORK, "truth_" + c2build.name())
    os.makedirs(tmp, exist_ok=True)
    bad = 0
    for seed in range(a.first, a.first + a.seeds):
        _src, p0, p2 = T.program(seed, 30, 40, "/TP /MT /Gy /O2".split(), tmp)
        o2, lib = CF.Obj(p2), I.make_lib([p0], 300)
        fns = {n: CF.Slim(CF.analyse(o2.insns(n), 0, o2.arch, None, None, o2.data), o2.fns[n][2]) for n in o2.fns}
        ix = T.ObjStats(fns, o2.arch)
        path = os.path.join(I.WORK, "find_%d.jsonl" % os.getpid())
        with open(path, "w") as f:
            f.write(json.dumps(head(ix.count, {}, lib.data, None)) + "\n")
            for r in rows(ix, [lib]):
                f.write(json.dumps(r) + "\n")
            for n, s in fns.items():
                f.write(json.dumps(dict(name=n, va=None, slim=slim(s))) + "\n")
        fd = I.Finder(ix, [lib], 300, False)
        want = cand_text(fd)
        for n, s in fns.items():
            want += hits_text(fd, n, fd.find(s, None, n))
        bad += compare(want, path, "%s seed %d" % (c2build.name(), seed))
        os.remove(path)
    return bad


def image(a):
    exe, lst, lib = a.args
    ix = I.Index(exe, lst)
    lib = I.Lib.load(lib)
    names = I.read_names(a.names)
    fd = I.Finder(ix, [lib], names=names)
    ix.names_, ix.known = fd.by_name, names
    vas = [int(x, 16) for x in a.vas.split(",")] if a.vas else [r[0] for r in ix.rows][a.at::a.every]
    vas = [v for v in vas if v in ix.at]
    path = os.path.join(I.WORK, "find_%d.jsonl" % os.getpid())
    with open(path, "w") as f:
        f.write(json.dumps(head(ix.count, fd.by_name, lib.data, ix.img)) + "\n")
        for r in rows(ix, [lib]):
            f.write(json.dumps(r) + "\n")
        for v in vas:
            f.write(json.dumps(dict(name=ix.by_va[v][2], va=v, slim=slim(ix.slim(v, False)))) + "\n")
    want, t = cand_text(fd), time.time()
    for v in vas:
        want += hits_text(fd, ix.by_va[v][2], fd.find(ix.slim(v), v, ix.by_va[v][2] or None))
    print("python: %d functions in %.0f s" % (len(vas), time.time() - t))
    t = time.time()
    bad = compare(want, path, "%d functions" % len(vas))
    print("rust (with reading the dump): %.0f s" % (time.time() - t))
    os.remove(path)
    return bad


def scans(a):
    """Two files of `inlinefind.py scan`, the first made with C2SCOPE_PY=1: every field of every hit, for the functions both have."""
    one, two = ({r["va"]: r for r in map(json.loads, open(p)) if "va" in r} for p in a.args)
    both = [v for v in one if v in two]
    bad = [v for v in both if one[v] != two[v] and not ("error" in one[v] and "error" in two[v])]
    print("%d functions in both, %d hits, %d functions differ" % (len(both), sum(len(one[v].get("hits", ())) for v in both), len(bad)))
    for v in bad[:3]:
        x, y = one[v], two[v]
        print(v, [(k, x[k], y.get(k)) for k in x if k != "hits" and x[k] != y.get(k)])
        for h, g in zip(x.get("hits", ()), y.get("hits", ())):
            d = [(k, h[k], g.get(k)) for k in h if h[k] != g.get(k)]
            if d:
                print("   ", h["helper"][:70], str(d)[:700])
                break
    return len(bad)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("what", choices=("programs", "image", "scans"))
    ap.add_argument("args", nargs="*")
    ap.add_argument("--first", type=int, default=1)
    ap.add_argument("--seeds", type=int, default=2)
    ap.add_argument("--names", action="append", default=[])
    ap.add_argument("--vas")
    ap.add_argument("--every", type=int, default=100)
    ap.add_argument("--at", type=int, default=0)
    a = ap.parse_args()
    sys.exit(1 if dict(programs=programs, image=image, scans=scans)[a.what](a) else 0)
