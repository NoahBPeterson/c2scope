#!/usr/bin/env python3
"""The Rust engine of tools/inlinefind.py (tools/c2rs/crates/inlinefind) against the Python: the same expressions.
usage: inlinefind_rs_diff.py algebra [--seeds N] [--first N]     random constructor calls: judge.py's normal forms
       inlinefind_rs_diff.py image IMAGE LIST [--every N] [--jobs N]   the functions of an image: instructions, values
       inlinefind_rs_diff.py object OBJ ..                              the functions of objects, alone and spliced
       inlinefind_rs_diff.py index IMAGE LIST                           the index: what is popped, counts, features"""
import argparse, json, os, random, subprocess, sys, tempfile
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import judge as J
BIN = os.path.join(ROOT, "tools", "c2rs", "target", "release", "c2scope")
KS = (0, 1, 2, 3, 4, 5, 7, 8, 15, 16, 24, 31, 32, 0x7f, 0x80, 0xff, 0x100, 0x7fff, 0x8000, 0xffff, 0x10000, 0xff00, 0xffffff,
      0x7fffffff, 0x80000000, 0xfffffffe, 0xffffffff, 0xfffffff8, 0x12345678)
CCS = ("e", "ne", "l", "ge", "g", "le", "b", "ae", "a", "be", "s", "ns", "p", "np", "o", "no")


def program(r, n):
    """n random constructor calls; a call's operands are earlier results, the last ones preferred."""
    st = [["c", 0], ["c", 1], ["a", "init", "esp"], ["a", "init", "eax"], ["a", "init", "ecx"], ["a", "phi", "eax"], ["k", "0.5"]]
    e = lambda: r.randrange(len(st)) if r.random() < .4 else r.randrange(max(0, len(st) - 12), len(st))
    while len(st) < n:
        k, w = r.random(), r.choice((8, 8, 16))
        if k < .12:
            st.append(["c", r.choice(KS) if r.random() < .8 else r.getrandbits(32)])
        elif k < .16:
            st.append(r.choice((["a", "init", "e%sx" % r.choice("abcd")], ["slot", "init", 4 * r.randrange(-3, 6)], ["a", "ret", "x"],
                                ["a", "sym", "?f@@Y'\\\"A\u00e9"], ["k", "1.5"])))
        elif k < .24:
            st.append(["ld", r.choice((8, 16, 32, 32, 64)), e()])
        elif k < .36:
            st.append(["add", e(), e()])
        elif k < .40:
            st.append(["scale", e(), r.choice(KS)])
        elif k < .43:
            st.append(r.choice((["neg", e()], ["low", e(), r.randrange(1, 33)], ["narrow", e(), w])))
        elif k < .53:
            st.append(["cond", r.choice(CCS), e(), e()])
            if r.random() < .6:
                st.append(["op", "bool", [[len(st) - 1]]])
            elif r.random() < .5:
                st.append(["negate", len(st) - 1])
        elif k < .68:
            st.append(["op", r.choice(("zext", "sext", "trunc", "trunc")), [w, [e()]]])
        elif k < .74:
            st.append(["op", "merge", [w, r.choice(("lo", "lo", "lo", "hi")), [e()], [e()]]])
        elif k < .92:
            st.append(["op", r.choice(("and", "and", "or", "xor", "xor", "mul", "fadd", "fmul", "fsub")), [[e()] for _ in range(r.choice((2, 2, 2, 3)))]])
        else:
            st.append(["op", r.choice(("shl", "shr", "sar")), [[e()], [e()]]])
    return st


def python(steps):
    """The lines `c2scope inlinefind-dump algebra` prints, and the number of steps done (sizes are kept bounded)."""
    es, out = [], []
    size = lambda e: sum(size(x) for x in e if isinstance(x, tuple)) + 1
    for s in steps:
        k = s[0]
        x = lambda n: es[s[n]]
        e = (J.C(s[1]) if k == "c" else ("k", s[1]) if k == "k" else ("a", s[1], s[2]) if k == "a" else ("a", s[1], ("s", s[2])) if k == "slot"
             else ("ld", s[1], x(2)) if k == "ld" else J.add(x(1), x(2)) if k == "add" else J.scale(x(1), s[2]) if k == "scale"
             else J.neg(x(1)) if k == "neg" else J.low(x(1), s[2]) if k == "low" else J.narrow(x(1), s[2]) if k == "narrow"
             else J.canon_cond(s[1], x(2), x(3)) if k == "cond" else (J.negate(x(1)) if x(1)[0] == "cond" else x(1)) if k == "negate"
             else J.op(s[1], *(es[a[0]] if isinstance(a, list) else a for a in s[2])))
        if size(e) > 400:                                  # too large to go on with: the step becomes a constant
            s[:] = ["c", len(es)]
            e = J.C(len(es))
        p, q = J.shape(e), J.shape(es[-1] if es else e)
        try:
            o = (p > q) - (p < q)
        except TypeError:                                  # (no such pair of operands in real code)
            o = None
        out.append((json.dumps(e, separators=(",", ":")), repr(e), J.width(e), o))
        es.append(e)
    return out


def rust(*args):
    return subprocess.run([BIN, "inlinefind-dump"] + list(args), capture_output=True, text=True)


def algebra(first, seeds, n=400):
    """(expressions compared, [difference])"""
    done, bad = 0, []
    for seed in range(first, first + seeds):
        steps = program(random.Random(seed), n)
        want = python(steps)
        with tempfile.NamedTemporaryFile("w", suffix=".json") as f:
            json.dump(steps, f)
            f.flush()
            r = rust("algebra", f.name)
        got = [x.split("\t") for x in r.stdout.splitlines()]
        if len(got) != len(want):
            bad.append("seed %d: %d lines, not %d %s" % (seed, len(got), len(want), r.stderr[:300]))
            continue
        for k, (w, g) in enumerate(zip(want, got)):
            done += 1
            if (w[0], w[1], str(w[2])) != tuple(g[:3]) or w[3] is not None and str(w[3]) != g[3]:
                bad.append("seed %d step %d %s:\n  python %s\n  rust   %s" % (seed, k, steps[k], w, g))
                break
    return done, bad


# --------------------------------------------------------------------------------------------- functions

def js(x):
    return json.dumps(x, separators=(",", ":"))


def ins_json(ins):
    """The instructions as the Rust prints them (a table that was not found or is empty: null)."""
    return js([[a, i.size, i.mn, i.ops, i.table or None] for a, i in sorted(ins.items())])


def slim_json(f):
    return js(dict(entry=f.entry, arch=f.arch, size=f.size, balanced=f.balanced, big=list(f.big.values()),
                   blocks=[[b, ev, v, t, p, x, f.last[b]] for b, (ev, v, t, p, x) in f.blocks.items()]))


def features_json(f):
    fs = [x for ev, v, t, _p, _s in f.blocks.values() for x in I.features(ev, v, t)]
    return "[" + ",".join(sorted(js(x) for x in fs)) + "]"


def analysed(CF, *args):
    """(Slim, None), (None, None) when it is not analysed, or (None, the exception's text)."""
    ins, entry, arch, img, pops, data, size = args
    try:
        a = CF.analyse(ins, entry, arch, img, pops, data)
    except Exception as e:                                 # the Python stops there: a difference to report
        return None, "%s: %s" % (type(e).__name__, e)
    return (CF.Slim(a, size) if a is not None else None), None


_W = {}


def _start(image, rows, path):
    import codeflow as CF
    global I
    import inlinefind as I
    _W.update(img=CF.Img(image), rows=rows, path=path, CF=CF)


def _pops(part):
    CF, out = _W["CF"], {}
    for va, size in part:
        r = {i.ops[0][1][1] if i.ops else 0 for i in CF.image_insns(_W["img"], va, size).values() if i.mn.startswith("ret")}
        if len(r) == 1:
            out[va] = r.pop()
    return out


def _compare(job):
    """[(va, what differs, Python's, Rust's)] of some lines of the Rust's output."""
    CF, (jobs, pop) = _W["CF"], job
    out = []
    with open(_W["path"], "rb") as f:
        for va, size, at in jobs:
            f.seek(at)
            got = f.readline().decode().rstrip("\n").split("\t")
            ins = CF.image_insns(_W["img"], va, size)
            s, err = analysed(CF, ins, va & 0xffffffff, _W["img"].arch, _W["img"], pop.get, None, size)
            want = [str(va), slim_json(s) if s else "-", features_json(s) if s else "-", ins_json(ins)]
            if err:
                out.append((va, "python stops", err, got[1][:200]))
                if want[3] != got[3]:
                    out.append((va, "instructions", want[3], got[3]))
                continue
            for name, w, g in zip(("instructions", "slim", "features"), (want[3], want[1], want[2]), (got[3], got[1], got[2])):
                if w != g:
                    out.append((va, name, w, g))
                    break
    return out


def image(path, functions, every, jobs):
    """(functions compared, [(va, what, Python's, Rust's)]) of each N-th function of the list."""
    import concurrent.futures as F
    import inlinefind as I
    import codeflow as CF
    img = CF.Img(path)
    rows = [(va & 0xffffffff, size) for va, size, _n in I.read_list(functions) if img.is_code(va & 0xffffffff)]
    with tempfile.NamedTemporaryFile(suffix=".txt") as f:
        r = subprocess.run([BIN, "inlinefind-dump", "image", path, functions, "--every", str(every), "--ins"], stdout=f, stderr=subprocess.PIPE)
        if r.returncode:
            raise SystemExit("inlinefind-dump: " + r.stderr.decode()[-500:])
        at, pos = [], 0
        with open(f.name, "rb") as g:
            for ln in g:
                at.append(pos)
                pos += len(ln)
        few = [(va, size, p) for (va, size), p in zip(rows[::every], at)]
        if len(at) != len(rows[::every]):
            raise SystemExit("%d lines for %d functions" % (len(at), len(rows[::every])))
        cut = lambda xs, n: [xs[k:k + n] for k in range(0, len(xs), n)]
        with F.ProcessPoolExecutor(jobs, initializer=_start, initargs=(path, rows, f.name)) as ex:
            pop = {}
            for p in ex.map(_pops, cut(rows, 400)):
                pop.update(p)
            bad = [x for b in ex.map(_compare, [(c, pop) for c in cut(few, 60)]) for x in b]
    return len(few), bad


def objects(paths):
    """(functions compared, [(name, what, Python's, Rust's)]) of the functions of some objects, alone and with the calls
    of the others' small functions replaced by their code (as inlinefind.make_lib does)."""
    import codeflow as CF
    global I
    import inlinefind as I
    done, bad = 0, []
    for path in paths:
        r = rust("object", path)
        if r.returncode:
            bad.append((path, "rust stops", "", r.stderr[-300:]))
            continue
        lines = [x.split("\t") for x in r.stdout.split("\n") if x]
        o = CF.Obj(path)
        code = {n: o.insns(n) for n in o.fns}
        pops = {}
        for n, ins in code.items():
            x = {i.ops[0][1][1] if i.ops else 0 for i in ins.values() if i.mn.startswith("ret")}
            if len(x) == 1:
                pops[n] = x.pop()
        if [json.loads(x[0]) for x in lines] != list(o.fns):
            bad.append((path, "functions", str(list(o.fns))[:300], str([x[0] for x in lines])[:300]))
            continue
        small = lambda n: n in code and o.fns[n][2] <= 300
        for (n, (_si, _off, size)), got in zip(o.fns.items(), lines):
            done += 1
            s, err = analysed(CF, code[n], 0, o.arch, None, pops.get, o.data, size)
            ins2, used = CF.splice(code.get, n, small)
            w, err2 = analysed(CF, ins2, 0, o.arch, None, pops.get, o.data, size)
            want = [js(n), ins_json(code[n]), slim_json(s) if s else "-", features_json(s) if s else "-",
                    slim_json(w) if w else "-", js(used)]
            if err or err2:
                bad.append((n, "python stops", err or err2, ""))
                continue
            for what, a, b in zip(("name", "instructions", "slim", "features", "spliced", "names"), want, got):
                if a != b:
                    bad.append((n, what, a, b))
                    break
    return done, bad


def index(path, functions):
    """The tables of the two indexes: [difference]."""
    import inlinefind as I
    with tempfile.TemporaryDirectory() as d:
        r = rust("index", path, functions, d)
        r2 = rust("index", path, functions, d)             # and read back from the file
        if r.returncode or r.stdout != r2.stdout:
            return ["the Rust index: " + (r.stderr[-300:] or "another one from its file")]
        got = json.loads(r.stdout)
    ix = I.Index(path, functions, True)
    want = dict(pop=sorted([a, b] for a, b in ix.pop.items()), count=sorted(([x, n] for x, n in ix.count.items()), key=lambda x: js(x)))
    key = lambda x: js(x)
    bits = {js(x): ix.bits(*x) for x in ix.count}
    order = sorted(js(x) for x in ix.count)
    bad = []
    for name, a, b in (("pop", want["pop"], got["pop"]), ("count", js(want["count"]), js(sorted(got["count"], key=key))),
                       ("feat", js([[va, sorted(js(x) for x in fs)] for va, fs in sorted(ix.feat.items())]),
                        js([[va, sorted(js(x) for x in fs)] for va, fs in got["feat"]])),
                       ("bits", [bits[x] for x in order], got["bits"])):
        if a != b:
            bad.append("%s differ" % name)
    return bad


def first_difference(a, b, around=110):
    n = next((k for k, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
    lo = max(0, n - around)
    return "    python ..%s\n    rust   ..%s" % (a[lo:n + around], b[lo:n + around])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="what", required=True)
    p = sub.add_parser("algebra")
    p.add_argument("--seeds", type=int, default=50)
    p.add_argument("--first", type=int, default=1)
    p = sub.add_parser("image")
    p.add_argument("image")
    p.add_argument("functions")
    p.add_argument("--every", type=int, default=1)
    p.add_argument("--jobs", type=int, default=3)
    p.add_argument("--show", type=int, default=8)
    p = sub.add_parser("object")
    p.add_argument("objects", nargs="+")
    p.add_argument("--show", type=int, default=8)
    p = sub.add_parser("index")
    p.add_argument("image")
    p.add_argument("functions")
    a = ap.parse_args()
    if a.what == "algebra":
        done, bad = algebra(a.first, a.seeds)
        print("%d expressions compared, %d programs differ" % (done, len(bad)))
        for b in bad[:5]:
            print(b[:3000])
        return 1 if bad else 0
    if a.what == "index":
        bad = index(a.image, a.functions)
        print("; ".join(bad) or "the index tables are the same")
        return 1 if bad else 0
    done, bad = image(a.image, a.functions, a.every, a.jobs) if a.what == "image" else objects(a.objects)
    kinds = {}
    for x in bad:
        kinds[x[1]] = kinds.get(x[1], 0) + 1
    print("%d functions compared, %d the same%s" % (done, done - len({x[0] for x in bad}), "; " + str(kinds) if bad else ""))
    for va, what, w, g in bad[:a.show]:
        print("  %s %s\n%s" % ("%x" % va if isinstance(va, int) else va, what, first_difference(w, g)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
