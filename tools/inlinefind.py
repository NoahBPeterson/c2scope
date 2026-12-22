#!/usr/bin/env python3
"""inlinefind: which small known functions are inlined in a function of an original binary, and where.
Doc: docs/c2/inlinefind.md.  Asked for by the Mount & Blade decompilation.

usage: inlinefind.py --image EXE --functions LIST --va VA [--size N] [--lib LIB ..] [--draft OBJ|ASM --func F] [-v]
       inlinefind.py lib UNIT.cpp|UNIT.obj .. --out LIB [--jobs N] -- FLAGS       the project's own inline functions
       inlinefind.py scan --image EXE --functions LIST [--lib LIB ..] [--vas FILE] --out HITS.jsonl
       inlinefind.py leads HITS.jsonl --out LEADS.md [--against OLD.jsonl] [--title TEXT]     a scan with --drafts as a list to read
       inlinefind.py expanded --image EXE --functions LIST --drafts FILE --out FILE   helpers the original calls, the draft expands
       inlinefind.py index --image EXE --functions LIST                           (made on the first use, cached)
       (--c2 BUILD picks the compiler `lib` uses)

LIST names the image's functions: `VA SIZE [NAME]` lines, a CSV with a header (address / va, size / size_bytes, name /
symbol) or JSONL with the same keys (a tools/corpus.py corpus works). The candidates are its functions of up to
--max-size bytes and the functions of each LIB; either is enough (--no-image-helpers leaves the first out).
--drafts: a JSON line per address, {va, obj, func}, and for `leads` also ob0 (the unit's /Ob0 object: what the source calls)
and unit (its source); {va, unit, error} for a draft that does not compile.
A unit that did not compile (`lib`) and a row that could not be compared with its draft (`scan`) are named on stderr and in
the output, and the exit status is 3; --allow-missing accepts them (they are still named).
A LIB holds the functions of the project's units compiled with /Ob0, so every inline function a unit uses has a body.

Per hit: the candidate, where its code lies in the caller, what each parameter is there, where the result goes, how
much of the candidate matched and what did not, and a confidence. A match says the code is there. Whether the original's
source called the function or wrote its statements out is not known: in byte-exact functions it calls it at one of three such
places (docs/c2/inlinefind.md 5), and the report prints the share.
"""
import argparse, collections, csv, glob, hashlib, json, math, os, pickle, re, subprocess, sys, time, zlib
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import c2build                                             # takes --c2 out of the command line
import codeflow as CF
from codeflow import Slim, C, add, scale, lin, op, is_c, canon_cond, CC_NEG, CC_SWAP, ESP0, M32
from judge import mk_sum, returns

ROOT = os.path.dirname(HERE)
WORK = os.path.join(ROOT, "work", "inlinefind")
VERSION = 5
WORK_LIMIT = 3000000            # steps (code stretches walked, stores and calls compared) spent on one function
WORK_EACH = 30000               # and on one candidate in it; both are the same count on every machine
CAP = 12.0                      # bits one constant, address or callee can add at most


# The engine is Rust (tools/c2rs/crates/inlinefind: `c2scope inlinefind`), some 50 times faster; this program compiles the
# units and prints the hits. C2SCOPE_PY=1, or a checkout without the binary, runs the Python engine below: the same hits
# (tests/inlinefind_find_diff.py). A change to the rules must be made in both.
RUST_BIN = os.path.join(HERE, "c2rs", "target", "release", "c2scope") + (".exe" if os.name == "nt" else "")


INCOMPLETE = 3                  # exit status: something was left out, and --allow-missing was not given


def rust(args, capture=False):
    """(exit status, output): 0, or INCOMPLETE with the output complete but for what it names."""
    r = subprocess.run([RUST_BIN, "inlinefind"] + [str(x) for x in args] + ["--cache", WORK], stdout=subprocess.PIPE if capture else None,
                       text=True)
    if r.returncode not in (0, INCOMPLETE):
        raise SystemExit(r.returncode)
    return r.returncode, r.stdout


def told(units, rows, allow):
    """Name on stderr every unit and row left out; the exit status. (cli.rs `told`)"""
    for u in units:
        print("inlinefind: not in the library, it did not compile: %s" % u, file=sys.stderr)
    for r in rows:
        print("inlinefind: %s not compared with its draft: %s %s" % (r["va"], r["why"], r["unit"]), file=sys.stderr)
    if units or rows:
        print("inlinefind: INCOMPLETE: %d units missing, %d rows not compared%s" % (
            len(units), len(rows), "" if allow else " (--allow-missing accepts this)"), file=sys.stderr)
    return INCOMPLETE if (units or rows) and not allow else 0


# ------------------------------------------------------------------------------------------- features of code

def subexprs(e):
    """(context, constant) pairs and operation names of an expression, for the frequency tables and the filter."""
    out = []

    def go(e, ctx):
        k = e[0]
        if k == "c":
            out.append((ctx, e[1]))
        elif k == "k":
            out.append(("fk", e[1]))
        elif k == "sum":
            out.append(("op", "sum"))
            if e[1]:
                out.append(("off" if ctx == "addr" else "add", e[1]))
            for c, t in e[2]:
                if c != 1:
                    out.append(("coef", c))
                go(t, "term")
        elif k == "ld":
            out.append(("op", "ld"))
            go(e[2], "addr")
        elif k == "op":
            out.append(("op", e[1]))
            for x in e[2:]:
                if isinstance(x, tuple):
                    go(x, "mask" if e[1] in ("and", "or", "xor") else "sh" if e[1] in ("shl", "shr", "sar") else "opnd")
        elif k == "cond":
            cond(e)

    def cond(c):
        out.append(("cc", ccname(c[1])))
        for x in c[3:]:
            if isinstance(x, tuple):
                go(x, "cmp")
    go(e[0] if isinstance(e[0], tuple) else e, e[1] if isinstance(e[0], tuple) else "val")
    return out


def ccname(cc):
    return min(cc, CC_NEG.get(cc, cc))


def features(ev, vals, term):
    """The (context, constant) pairs of a stretch of code."""
    out = []
    for e in ev:
        if e[0] == "st":
            out.append(("op", "st"))
            out += subexprs((e[2], "addr")) + subexprs((e[3], "st"))
        elif e[0] == "call":
            t = e[1]
            out.append(("call", t[1] if is_c(t) else t[2]) if is_c(t) or t[:2] in (("a", "sym"), ("a", "imp")) else ("op", "icall"))
            if t[0] == "ld":
                out += subexprs((t, "val"))
            for a in e[3]:
                out += subexprs((a, "arg"))
        else:
            out.append(("op", e[1]))
    for v in vals:
        out += subexprs((v[0], "val"))
    if term[0] == "cond":
        out += subexprs(term[1])
    elif term[0] == "switch":
        out.append(("op", "switch"))
    return out


# --------------------------------------------------------------------------------------------------- the image index

def read_list(path):
    """[(va, size, name)] of a function list: JSONL, CSV with a header, or `VA SIZE [NAME]` lines."""
    out, text = [], open(path, errors="replace").read()
    first = text.lstrip()[:1]
    num = lambda x, base=16: x if isinstance(x, int) else int(str(x), 0 if str(x).lower().startswith("0x") else base)
    if first == "{":
        for ln in text.splitlines():
            r = json.loads(ln) if ln.strip() else {}
            va = r.get("va", r.get("address"))
            if va is not None and r.get("size", r.get("size_bytes")):
                out.append((num(va), num(r.get("size", r.get("size_bytes")), 10), r.get("name") or r.get("sym") or ""))
    elif "," in text.split("\n", 1)[0]:
        for r in csv.DictReader(text.splitlines()):
            va, size = r.get("address") or r.get("va"), r.get("size_bytes") or r.get("size")
            if va and size:
                out.append((num(va), num(size, 10), r.get("name") or r.get("symbol") or ""))
    else:
        for ln in text.splitlines():
            f = ln.split("#")[0].split()
            if len(f) >= 2:
                out.append((num(f[0]), num(f[1], 10), " ".join(f[2:])))
    if not out:
        raise SystemExit("inlinefind: %s: no function read (want VA SIZE [NAME] lines, CSV or JSONL)" % path)
    return sorted({va: (va, size, name) for va, size, name in out}.values())


class Index:
    """The image's functions analysed: slim(va), the frequency tables, feature -> functions; cached in work/inlinefind."""

    def __init__(self, image, functions, quiet=False):
        self.img, self.rows = CF.Img(image), read_list(functions)
        rows = [r for r in self.rows if self.img.is_code(r[0] & M32)]
        self.rows = [(va & M32, size, name) for va, size, name in rows]
        self.by_va = {r[0]: r for r in self.rows}
        st = os.stat(image)
        h = hashlib.sha256(repr((VERSION, os.path.abspath(image), st.st_size, st.st_mtime_ns, [r[:2] for r in self.rows],
                                 open(CF.__file__).read(), open(os.path.join(HERE, "judge.py")).read())).encode()).hexdigest()[:16]
        os.makedirs(WORK, exist_ok=True)
        self.path = os.path.join(WORK, "index_%s_%s" % (os.path.basename(image).replace("&", "_"), h))
        self.hash, self.cache = h, {}
        if not os.path.exists(self.path + ".idx"):
            self.build(quiet)
        d = pickle.load(open(self.path + ".idx", "rb"))
        self.at, self.pop, self.count, self.total, self.feat = d["at"], d["pop"], d["count"], d["total"], d["feat"]
        self.blob = open(self.path + ".bin", "rb")

    def build(self, quiet):
        t0 = time.time()
        if not quiet:
            print("inlinefind: indexing %d functions of %s (once) ..." % (len(self.rows), self.img.path), file=sys.stderr)
        pop, ins = {}, {}
        for va, size, _n in self.rows:                     # what each function pops, from its `ret N`
            code = CF.image_insns(self.img, va, size)
            ins[va] = code
            r = {i.ops[0][1][1] if i.ops else 0 for i in code.values() if i.mn.startswith("ret")}
            if len(r) == 1:
                pop[va] = r.pop()
        at, feat, count, one = {}, {}, collections.Counter(), {}
        tmp = "%s.%d.tmp" % (self.path, os.getpid())
        with open(tmp, "wb") as f:
            pos = 0
            for va, size, _n in self.rows:
                a = CF.analyse(ins[va], va, self.img.arch, self.img, pop.get)
                if a is None:
                    continue
                s = Slim(a, size)
                fs = []
                for ev, vals, term, _p, _s in s.blocks.values():
                    fs += features(ev, vals, term)
                count.update(fs)
                feat[va] = frozenset(one.setdefault(x, x) for x in fs if x[0] != "op")
                z = zlib.compress(pickle.dumps(s, 4), 1)
                f.write(z)
                at[va] = (pos, len(z))
                pos += len(z)
        os.replace(tmp, self.path + ".bin")
        for x in {x for fs in feat.values() for x in fs if x[0] == "call"}:
            count[x] = sum(x in fs for fs in feat.values()) if len(feat) < 200 else count[x]
        total = collections.Counter()
        for (ctx, _k), n in count.items():
            total[ctx] += n
        pickle.dump(dict(at=at, pop=pop, count=count, total=total, feat=feat), open(tmp, "wb"), 4)
        os.replace(tmp, self.path + ".idx")
        for ext in (".bin", ".idx"):
            newest(os.path.join(WORK, "index_%s_*%s" % (os.path.basename(self.img.path).replace("&", "_"), ext)), 3)
        if not quiet:
            print("inlinefind: index written in %.0f s" % (time.time() - t0), file=sys.stderr)

    def slim(self, va, keep=True):
        s = self.cache.pop(va, None)                       # (the most recently used last)
        if s is None and va in self.at:
            p, n = self.at[va]
            self.blob.seek(p)
            s = pickle.loads(zlib.decompress(self.blob.read(n)))
        if s is not None and keep:
            self.cache[va] = s
            while len(self.cache) > 40:
                del self.cache[next(iter(self.cache))]
        return s

    def bits(self, ctx, k):
        """How surprising constant k is in this context: -log2 of its share there, 0.3 .. CAP."""
        n, t = self.count.get((ctx, k), 0), self.total.get(ctx, 0)
        return min(CAP, max(0.3, -math.log2((n + 1.0) / (t + 2.0)))) if t > 50 else default_bits(ctx, k)

    def analyse(self, va, size):
        return CF.analyse(CF.image_insns(self.img, va, size), va & M32, self.img.arch, self.img, self.pop.get)


def default_bits(ctx, k):
    """Without an image's statistics (a draft checked alone): small round numbers are common, others are not."""
    if ctx in ("op", "cc"):
        return 2.0
    if ctx == "call":
        return 9.0
    return 1.0 if k in (0, 1, M32, "0.0", "1.0") else 4.0 if isinstance(k, int) and k < 64 else 8.0


# ------------------------------------------------------------------------------------------------------- patterns

def var(e):
    return e[0] == "a" and e[1][0] == "?"


def pat(e, memo, resolve):
    """A candidate's expression as a pattern: its own inputs, call results, joins and frame addresses are variables."""
    r = memo.get(e)
    if r is not None:
        return r
    k = e[0]
    if k in ("c", "k"):
        r = e
    elif k == "a":
        if e == ESP0:
            r = ("a", "?loc", 0)
        elif e[1] == "imp":
            r = e
        elif e[1] == "sym":
            va = resolve(e[2])
            r = C(va) if va is not None else ("a", "?sym", e[2])
        else:
            r = ("a", "?" + e[1], e[2])
    elif k == "sum":
        c, ts = lin(e)
        if ts.get(ESP0) == 1:
            ts = dict(ts)
            del ts[ESP0]
            off = c - (1 << 32) if c & 0x80000000 else c
            r = add(("a", "?loc", off), *(scale(pat(t, memo, resolve), n) for t, n in ts.items()))
        else:
            r = add(C(c), *(scale(pat(t, memo, resolve), n) for t, n in ts.items()))
    elif k == "ld":
        r = ("ld", e[1], pat(e[2], memo, resolve))
    else:
        r = tuple(pat(x, memo, resolve) if isinstance(x, tuple) else x for x in e)
    memo[e] = r
    return r


class Helper:
    """A candidate: name, va, size, where it comes from, the function itself (raw) and as a pattern (seg)."""

    def __init__(self, name, va, size, src, raw, resolve={}.get, data=None, spliced=()):
        self.name, self.va, self.size, self.src, self.raw = name, va, size, src, raw
        self.memo, self.segs, self.resolve, self.data, self.spliced = {}, {}, resolve, data or {}, spliced
        self.full = None                                   # {item: bits} of a match with itself
        self.same = []                                     # other names with the same code

    def __getstate__(self):
        d = dict(self.__dict__)
        d["memo"], d["segs"], d["resolve"], d["data"] = {}, {}, None, None
        return d

    def seg(self, b):
        r = self.segs.get(b)
        if r is None:
            ev, vals, t, chain = self.raw.seg(b)
            p = lambda e: pat(e, self.memo, self.resolve)
            out = []
            for n, e in enumerate(ev):
                if e[0] == "st":
                    if ESP0 in lin(e[2])[1] and lin(e[2])[1][ESP0] == 1:
                        continue                           # the candidate's own locals
                    out.append((n, ("st", e[1], p(e[2]), p(e[3]), e[4])))
                elif e[0] == "call":
                    out.append((n, ("call", p(e[1]), p(e[2]), tuple(p(a) for a in e[3]), e[4])))
                else:
                    out.append((n, (e[0], e[1], p(e[2]), p(e[3]), p(e[4]), e[5])))
            if t[0] == "cond":
                t = ("cond", p(t[1])) + t[2:]
            elif t[0] == "switch":
                t = ("switch", p(t[1])) + t[2:]
            elif t[0] == "ret":
                t = ("ret", self.result(t), None, t[3])
            r = self.segs[b] = (out, vals, t, chain)
        return r

    def result(self, t):
        """The pattern of the returned value, or None (nothing returned, or a value that is only left over)."""
        r = returns(self.name) if self.src != "image" else None
        if r == "void":
            return None
        v = t[2] if (r == "float" or r is None and t[2] is not None) and t[2] is not None else t[1]
        return pat(v, self.memo, self.resolve) if v is not None else None

    def heads(self):
        """The starts of the code between two branches, the entry first."""
        out, todo = [], [self.raw.entry]
        while todo:
            b = todo.pop(0)
            if b in out or b not in self.raw.blocks:
                continue
            out.append(b)
            todo += self.raw.succ(self.raw.seg(b)[2])
        return out

    def imps(self):
        return {e[1] for b in self.raw.blocks.values() for e in b[0] if e[0] == "call" and e[1][:2] == ("a", "imp")}

    def features(self):
        """{feature: True} of the parts a match can rest on (offsets left out: a folded argument shifts them)."""
        out = []
        for b in self.heads():
            ev, _v, t, _c = self.raw.seg(b)
            ev = [e for e in ev if not (e[0] == "st" and lin(e[2])[1].get(ESP0) == 1)]
            v = [(t[1], 0, None)] + ([(t[2], 0, None)] if t[2] is not None else []) if t[0] == "ret" else []
            out += features(ev, v, t)
        return {x for x in self.resolved(out) if x[0] != "op"}

    def resolved(self, fs):
        """Features with the callees the project names at their addresses in the image; a callee without one is left out."""
        out, imps = set(), self.imps()
        for c, k in fs:
            if c == "call" and isinstance(k, str) and ("a", "imp", k) not in imps:
                k = self.resolve(k)
                if k is None:
                    continue
            out.add((c, k))
        return out


# ------------------------------------------------------------------------------------------------------- matching

SEEN = ("#", "#")                # the binding that lists the constants already counted
LOCAL = "local"                 # what a parameter is bound to that points to a variable of the caller's own


class Matcher:
    def __init__(self, bits, img=None, resolve=lambda n: None):
        self.bits, self.img, self.resolve = bits, img, resolve
        self.work, self.stop = 0, 1 << 60                  # steps done, and where this candidate's search ends

    def subst(self, e, s):
        """The pattern e with the bound variables put in, normalised again (a constant argument folds here)."""
        if not s:
            return e
        k = e[0]
        if k in ("c", "k"):
            return e
        if k == "a":
            return s.get(e, e)
        if k == "sum":
            return add(C(e[1]), *(scale(self.subst(t, s), c) for c, t in e[2]))
        if k == "ld":
            a = self.subst(e[2], s)
            if self.on_frame(a):
                v = ("a", "?mem", (e[1], a))
                return s.get(v, v)
            return ("ld", e[1], a) if a != e[2] else e
        if k == "op":
            new = tuple(self.subst(x, s) if isinstance(x, tuple) else x for x in e[2:])
            if new == e[2:]:
                return e
            try:
                return op(e[1], *new)
            except Exception:
                return ("op", e[1]) + new
        if k == "cond":
            a, b = self.subst(e[3], s), self.subst(e[4], s)
            if (a, b) == e[3:]:
                return e
            return canon_cond(e[1], a, b) if e[2] == "cmp" else ("cond", e[1], e[2], a, b)
        return e

    @staticmethod
    def on_frame(a):
        ts = lin(a)[1]
        return any(t == ESP0 or t[:2] == ("a", LOCAL) for t in ts)

    def fact(self, s, ctx, k):
        """The bits of constant k, once: the same mask or field offset met again in one candidate proves little."""
        b, seen = self.bits(ctx, k), s.get(SEEN, SEEN)
        if (ctx, k) in seen:
            return min(b, 1.0)
        s[SEEN] = seen + ((ctx, k),)
        return b

    def bind(self, s, v, c):
        """Bind variable v to the caller's c, or check it against what it is bound to. Bits, or None."""
        b = s.get(v)
        if b is None:
            if v[1] == "?sym":
                return self.symbol(s, v, c)
            s[v] = c
            return 0.0
        if b == c:
            return 0.5 if is_c(c) else 3.0
        if b[0] == "ld" and c[0] == "ld" and b[2] == c[2]:   # the low bits of it were read before, or are now
            if c[1] > b[1]:
                s[v] = c
            return 2.5
        if b[:2] == ("op", "trunc") and b[3] == c or c[:2] == ("op", "trunc") and c[3] == b:
            if b[:2] == ("op", "trunc"):
                s[v] = c
            return 2.5
        return None

    def symbol(self, s, v, c):
        if c[:2] == ("a", "sym"):
            s[v] = c
            return CAP if c[2] == v[2] else 0.0
        if not is_c(c) or self.img is None or not self.img.inside(c[1]):
            return None
        data = self.data.get(v[2]) if self.data else None
        if data is not None and v[2].startswith("??_C@"):
            n = data.find(b"\0") + 1 or len(data)
            if bytes(self.img.read(c[1], n)) != data[:n]:
                return None
            s[v] = c
            return CAP
        if v[2].startswith("??_C@"):
            return None
        s[v] = c
        return 0.5

    def uni(self, s, p, c, ctx):
        """match(), an operation met a second time (a division's magic product, a square) counted once."""
        if p[0] != "op":
            return self.expr(s, p, c, ctx)
        key = ("=", p)
        old = key in s.get(SEEN, SEEN)
        r = self.expr(s, p, c, ctx)
        if r is not None and not old:
            s[SEEN] = s.get(SEEN, SEEN) + (key,)
        return r if r is None or not old else min(r, 0.5)

    def expr(self, s, p, c, ctx):
        """Match the pattern p against the caller's expression c under the bindings s (extended). Returns the bits of
        evidence (what is the chance that an unrelated expression fits?), or None. On None s may be half extended."""
        k = p[0]
        if k == "a":
            if p[1][0] == "?":
                return self.bind(s, p, c)
            if p[1] == "imp":
                return self.fact(s, "call", p[2]) if p == c else None
            return 3.0 if p == c else None
        if c[0] == "a" and c[1] == "big":
            c = self.big.get(c, c)
        if k != "c" and p in s.values():                   # a parameter's value put in by subst: one fact, however long
            if p == c:
                return 3.0
            if p[0] == c[0] == "ld" and p[2] == c[2]:      # its low bits here, all of it there
                if c[1] > p[1]:
                    for v in [v for v, x in s.items() if x == p]:
                        s[v] = c
                return 2.5
        if k == "c":
            if c[0] == "c":
                return self.fact(s, ctx, p[1]) if p[1] == c[1] else None
            if c[:2] == ("a", "sym") and p[1] > 0x10000:   # the draft names what the image has an address for
                v = self.resolve(c[2])
                if v is not None:
                    return self.fact(s, ctx, p[1]) if v == p[1] else None
                a = ("a", "?adr", c[2])
                return self.bind(s, a, p) if a in s else (s.__setitem__(a, p), 1.0)[1]
            if c[0] == "sum" and 0x10000 < p[1] < 1 << 31 and len(c[2]) == 1:      # a field of a global: symbol + offset
                v = self.address(s, p[1], c[1], dict((t, k) for k, t in c[2]))
                return None if v is None or (v[0] + c[1]) & M32 != p[1] else self.fact(s, ctx, p[1]) if v[1] is None else v[1]
            return None
        if k == "k":
            return self.fact(s, "fk", p[1]) if p == c else None
        if k == "ld":
            if any(t in s for t in lin(p[2])[1]):
                a = self.subst(p[2], s)
                p = ("ld", p[1], a)
                if self.on_frame(a):                       # a variable of the caller's own: whatever it holds
                    return self.bind(s, ("a", "?mem", (p[1], a)), c)
            if c[0] == "ld":
                if c[1] != p[1] and not (ctx == "mask" and c[1] < p[1]):
                    return None
                r = self.uni(s, p[2], c[2], "addr")
                return None if r is None else r + 0.7
            return self.local(s, p, c)
        if k == "sum":
            return self.sums(s, p, c, ctx)
        if k == "op":
            if c[0] == "op" and c[1] == p[1] and len(c) == len(p):
                sub = "mask" if p[1] in ("and", "or", "xor") else "sh" if p[1] in ("shl", "shr", "sar") else "opnd"
                r0 = self.bits("op", p[1])
                if p[1] in ("and", "or", "xor", "mul", "fadd", "fmul"):
                    r = self.bag(s, list(p[2:]), list(c[2:]), sub)
                else:
                    r = 0.0
                    for x, y in zip(p[2:], c[2:]):
                        if isinstance(x, tuple):
                            q = (self.cond(s, x, y) or (None, None))[1] if x[0] == "cond" else self.uni(s, x, y, sub)
                            if q is None:
                                r = None
                                break
                            r += q
                        elif x != y:
                            r = None
                            break
                if r is not None:
                    return r + r0
                return None
            if p[1] in ("and", "or", "xor", "fadd", "fmul") and c[0] == "op" and c[1] == p[1] and len(c) > len(p):
                fixed = [x for x in p[2:] if not var(x)]
                free = [x for x in p[2:] if var(x) and x not in s]
                if len(free) == 1 and len(fixed) == len(p) - 3:
                    rest, r = list(c[2:]), self.bits("op", p[1])
                    for x in fixed:
                        for y in rest:
                            s2 = dict(s)
                            q = self.uni(s2, x, y, "mask")
                            if q is not None:
                                s.update(s2)
                                rest.remove(y)
                                r += q
                                break
                        else:
                            return None
                    s[free[0]] = ("op", p[1]) + tuple(rest)
                    return r
            if p[1] in ("trunc", "zext", "sext") and var(p[3]) and p[3] not in s and c[0] != "sum":
                s[p[3]] = c                                # a byte or word parameter: the caller's value has that width
                return 0.0
            return None
        return None

    def local(self, s, p, c):
        """A load through a parameter that points to the caller's own variable: the caller has the variable's value."""
        c0, ts = lin(p[2])
        vs = [t for t in ts if var(t)]
        if len(ts) == 1 and vs and ts[vs[0]] == 1 and vs[0] not in s and vs[0][1] in ("?init",):
            v = vs[0]
            s[v] = ("a", LOCAL, v[2])
            m = ("a", "?mem", (p[1], add(C(c0), s[v])))
            s[m] = c
            return 0.0
        return None

    def bag(self, s, ps, cs, ctx):
        """The operands of a commutative operation in any order."""
        if not ps:
            return 0.0
        ps = sorted(ps, key=lambda x: (var(x), x[0] != "c"))
        p, rest = ps[0], ps[1:]
        for n, c in enumerate(cs):
            s2 = dict(s)
            r = self.uni(s2, p, c, ctx)
            if r is not None:
                q = self.bag(s2, rest, cs[:n] + cs[n + 1:], ctx)
                if q is not None:
                    s.update(s2)
                    return r + q
        return None

    def address(self, s, pc, cc, ct):
        """The draft writes `symbol + cc + ..` where the image has one constant pc: (the symbol's address, bits), and the
        symbol is taken out of the terms ct. bits is None for a symbol with a known address (the constant is then a fact
        like any other); another symbol stands for whatever address it is first seen with, everywhere the same."""
        y = next((t for t, k in ct.items() if t[:2] == ("a", "sym") and k == 1), None)
        if y is None:
            return None
        v, a = self.resolve(y[2]), ("a", "?adr", y[2])
        bits = None
        if v is None and a in s:
            v, bits = s[a][1], 0.5
        elif v is None:
            v, bits = (pc - cc) & M32, 1.0
            if not 0x10000 < v < 1 << 31:
                return None
            s[a] = C(v)
        del ct[y]
        return v, bits

    def sums(self, s, p, c, ctx):
        if any(t in s for t in lin(p)[1]):                 # a bound parameter may be a sum itself
            p = self.subst(p, s)
            if p[0] != "sum":
                return self.uni(s, p, c, ctx)
        pc, pt = lin(p)
        cc, ct = lin(c)
        ct = dict(ct)
        r = self.bits("op", "sum") if ctx != "addr" else 0.0
        known = None
        if 0x10000 < pc < 1 << 31 and not any(t[0] == "a" and t[1] in ("sym", "?sym") for t in pt):
            v = self.address(s, pc, cc, ct)
            if v:
                cc, known = (cc + v[0]) & M32, v[1]
        free = []
        parts = {u for b in s.values() if b[0] == "sum" for _c, u in b[2]}
        for t, k in sorted(pt.items(), key=lambda x: var(x[0])):
            if var(t) and t not in s:
                free.append((k, t))
                continue
            if ct.get(t) == k and t in parts:              # put in for a parameter: one fact with the others
                del ct[t]
                r += 1.0
                continue
            for u in [u for u, m in ct.items() if m == k]:
                s2 = dict(s)
                q = self.uni(s2, t, u, "term")
                if q is not None:
                    s.update(s2)
                    del ct[u]
                    r += q + (self.fact(s, "coef", k) if k != 1 else 0)
                    break
            else:
                return None
        octx = "off" if ctx == "addr" else "add"
        if not free:
            if ct or (cc - pc) & M32:
                return None
            return r + (self.offset(s, octx, pt, pc) if known is None else known)
        free.sort(key=lambda x: -(x[0] if x[0] < 1 << 31 else (1 << 32) - x[0]))
        for k, t in free[:-1]:
            us = [u for u, m in ct.items() if m == k]
            if not us:
                return None
            u = us[0]
            q = self.bind(s, t, u)
            if q is None:
                return None
            del ct[u]
            r += q + (self.fact(s, "coef", k) if k != 1 else 0)
        k, t = free[-1]
        rest = mk_sum(cc - pc, ct)
        if k == 1:
            if t[1] == "?sym" and not is_c(rest) and rest[:2] != ("a", "sym"):
                return None
            q = self.bind(s, t, rest)
            # the offset is evidence only when what is left is a plain value: `p->f8` against [esi+8], not [esi+0xe8]
            return None if q is None else r + q + (known if known is not None else self.fact(s, octx, pc) if pc and rest[0] != "sum" and rest[0] != "c" else 0)
        rc, rt = lin(rest)
        if all(m % k == 0 for m in rt.values()) and rc % k == 0:
            q = self.bind(s, t, mk_sum(rc // k, {u: m // k for u, m in rt.items()}))
            return None if q is None else r + q + (self.fact(s, "coef", k) if rt else 0)
        return None

    def offset(self, s, ctx, terms, k):
        """The bits of an equal constant beside equal terms. When a parameter took up an offset of the caller's
        (`&obj->pos` passed for `v`), the sum's constant is the caller's: only the step between two fields was predicted."""
        if not k:
            return 0.5
        for v, b in s.items():
            if v[0] == "a" and b[0] == "sum" and b[1] and dict((t, c) for c, t in b[2]) == terms:
                return min(2.0, self.fact(s, ctx, (k - b[1]) & M32)) if k != b[1] else 0.5
        return self.fact(s, ctx, k)

    def cond(self, s, p, c):
        """(sense, bits) of the caller's condition c against the pattern p: sense False when c is p's opposite."""
        if c[0] != "cond" or c[2] != p[2]:
            return None
        r0 = self.bits("cc", ccname(p[1]))
        for a, b, cc in ((p[3], p[4], p[1]), (p[4], p[3], CC_SWAP.get(p[1]))):
            if cc is None or c[1] not in (cc, CC_NEG.get(cc)):
                continue
            s2 = dict(s)
            r = self.uni(s2, a, c[3], "cmp") if not var(a) else 0.0
            if r is None:
                continue
            q = self.uni(s2, b, c[4], "cmp")
            if q is None:
                continue
            if var(a):
                r = self.uni(s2, a, c[3], "cmp")
                if r is None:
                    continue
            s.update(s2)
            return c[1] == cc, r + q + r0
        # x >= k against x > k - 1 on the other sense: canon_cond writes one of them; the opposite is written by it too
        if p[2] == "cmp":
            n = canon_cond(CC_NEG[p[1]], p[3], p[4]) if p[1] in CC_NEG else None
            if n and n[1] != CC_NEG.get(p[1]) and c[1] == n[1]:
                s2 = dict(s)
                q = self.uni(s2, n[3], c[3], "cmp")
                r = self.uni(s2, n[4], c[4], "cmp") if q is not None else None
                if r is not None:
                    s.update(s2)
                    return False, r + q + r0
        return None

    def event(self, s, p, c):
        if p[0] != c[0]:
            return None
        if p[0] == "st":
            if p[1] != c[1]:
                return None
            r = self.uni(s, p[2], c[2], "addr")
            if r is None:
                return None
            if self.on_frame(c[2]) and self.lone(p[2]):    # an out parameter that is a local of the caller
                r = min(r, 0.3)
            q = self.uni(s, p[3], c[3], "st")
            if q is None:
                return None
            if p[3][0] in ("ld", "a"):                     # a copy: structures are copied field by field everywhere
                return min(r + q, 5.0 if r > 5 else 1.5)
            return r + q + 0.7
        if p[0] == "call":
            t, u = p[1], c[1]
            if is_c(t) and is_c(u):
                if t != u:
                    return None
                r = self.fact(s, "call", t[1])
            elif t[:2] == ("a", "imp"):
                r = self.uni(s, t, u, "call")
            elif t[:2] == ("a", "?sym") and u[:2] == ("a", "sym"):
                r = 9.0 if t[2] == u[2] else None          # two objects: by name
            elif is_c(t) and u[:2] == ("a", "sym") or t[:2] == ("a", "?sym"):
                r = self.uni(s, t, u, "call")
            elif t[0] == u[0] == "ld":
                r = self.uni(s, t, u, "val")
            else:
                return None
            if r is None:
                return None
            bad = 0
            for a, b in zip(p[3], c[3]):
                s2 = dict(s)
                q = self.uni(s2, self.subst(a, s2), b, "arg")
                if q is None:
                    bad += 1
                else:
                    s.update(s2)
                    r += q
            if bad > (len(p[3]) >= 4):                     # one of four may be a push read wrongly, no more
                return None
            s2 = dict(s)
            q = self.uni(s2, self.subst(p[2], s2), c[2], "arg")
            if q is not None:
                s.update(s2)
                r += min(q, 4.0)
            s[("a", "?ret", p[4])] = ("a", "ret", c[4])
            s[("a", "?fret", p[4])] = ("a", "fret", c[4])
            return max(0.3, r - 3 * bad)
        if p[1] != c[1]:
            return None
        r = 0.0
        for x, y in ((p[2], c[2]), (p[3], c[3]), (p[4], c[4])):
            q = self.uni(s, x, y, "arg")
            if q is None:
                return None
            r += q
        return min(r, 4.0)                                 # a block copy or fill of some size is in every program

    @staticmethod
    def lone(a):
        return any(var(t) for t in lin(a)[1])

    # the walk ----------------------------------------------------------------------------------------------
    def match(self, h, f, ps, cs, given=None, ratio=0.0):
        """Walk candidate h from its block ps and caller f from cs in step. Returns the Walk, whatever its worth; it
        stops once more is missing than a share `ratio` of the candidate allows."""
        self.data, self.big = h.data, f.big
        w = Walk(self, h, f)
        if h.full:
            w.spare = sum(h.full.values()) * (1.05 - ratio)
        w.s.update(given or {})
        w.go(ps, cs, None, 1)
        w.finish(ps)
        return w


class Walk:
    """One candidate laid over one place of the caller: `got` {item: bits}, `s` the bindings, `at` caller addresses."""

    def __init__(self, m, h, f):
        self.m, self.h, self.f = m, h, f
        self.s, self.got, self.seen, self.exits, self.used = {}, {}, set(), [], set()
        self.at, self.exprs, self.cut, self.lost, self.blocks = set(), [], {}, set(), []
        self.conds, self.valued = 0, None
        self.steps, self.spare, self.gone = 0, 1e9, 0.0

    def miss(self, item, key):
        """Part `item` of the candidate is not in the caller."""
        if item not in self.lost:
            self.lost.add(item)
            k = (self.h.full or {}).get(key, 0)
            self.spare -= k
            self.gone += k
            if self.gone > 15 and sum(self.got.values()) < 0.5 * self.gone:
                self.spare = -1.0                          # more is missing than found: another function

    def go(self, ps, cs, src, skips):
        m, h, f = self.m, self.h, self.f
        if (ps, cs) in self.seen or cs not in f.blocks or self.steps > 400 or self.spare < 0:
            return
        self.seen.add((ps, cs))
        self.steps += 1
        m.work += 1
        pev, _pv, pt, _pc = h.seg(ps)
        cev, cv, ct, chain = f.seg(cs)
        self.blocks += [b for b in chain if b not in self.blocks]
        self.events(ps, pev, cev)
        if pt[0] == "cond":
            pc = m.subst(pt[1], self.s)
            d = decide(pc)
            if d is not None:
                self.cut[ps] = d
                self.go(pt[2] if d else pt[3], cs, src, skips)
                return
            if ct[0] == "cond" and (ct[4],) not in self.used:
                r = m.cond(self.s, pc, ct[1])
                if r is not None:
                    self.got["c", ps] = r[1]
                    self.used.add((ct[4],))
                    self.conds += 1
                    self.at.add(ct[4])
                    self.exprs += [ct[1]]
                    a, b = (ct[2], ct[3]) if r[0] else (ct[3], ct[2])
                    self.go(pt[2], a, chain[-1], skips)
                    self.go(pt[3], b, chain[-1], skips)
                    return
            rv = self.bool_arms(pt)
            if rv is not None:                             # `if (c) return 1; return 0;` as one value
                for v, at, place in cv:
                    if v[:2] == ("op", "bool"):
                        r = m.cond(self.s, pc, v[2])
                        if r is not None:
                            self.got["c", ps] = r[1]
                            self.at.add(at)
                            self.valued = (v, at, place)
                            self.exprs.append(v)
                            for t in (pt[2], pt[3]):
                                self.cut[t] = "value"
                            return
            self.miss(ps, ("c", ps))
            if skips and self.spare >= 0:                                      # the caller knows the answer, or it moved: try one arm
                best = None
                for t in (pt[2], pt[3]):
                    w = Walk(m, h, f)
                    w.spare = self.spare
                    w.s, w.used, w.seen = dict(self.s), set(self.used), set(self.seen)
                    w.go(t, cs, src, 0)
                    if best is None or sum(w.got.values()) > sum(best.got.values()):
                        best = w
                if best.got:
                    self.s, self.used = best.s, best.used
                    self.got.update(best.got)
                    self.at |= best.at
                    self.exprs += best.exprs
                    self.exits += best.exits
                    self.lost |= best.lost
                    self.cut.update(best.cut)
                    self.conds += best.conds
                    self.valued = self.valued or best.valued
                    self.blocks += [b for b in best.blocks if b not in self.blocks]
            return
        if pt[0] == "switch":
            if ct[0] == "switch" and len(ct[2]) >= len(pt[2]):
                s2 = dict(self.s)
                r = m.uni(s2, m.subst(pt[1], s2), ct[1], "cmp")
                if r is not None:
                    self.s = s2
                    self.got["c", ps] = r + 3
                    self.at.add(ct[3])
                    for a, b in dict(zip(pt[2], ct[2])).items():
                        self.go(a, b, chain[-1], skips)
                    return
            self.miss(ps, ("c", ps))
            return
        if pt[0] == "ret":
            self.exits.append((ps, cs, src, pt[1]))
            if pt[1] is not None:
                self.result(ps, pt[1], cs, src, cv, ct)

    def bool_arms(self, pt):
        """The two constants a condition's arms return at once, or None."""
        out = []
        for t in (pt[2], pt[3]):
            ev, _v, x, _c = self.h.seg(t)
            if ev or x[0] != "ret" or x[1] is None or not is_c(x[1]):
                return None
            out.append(x[1][1] & 0xff)
        return out if sorted(out) in ([0, 1], [0, 0xff]) else None

    def events(self, ps, pev, cev):
        if not pev:
            return
        full = self.h.full or {}
        for n, e in sorted(pev, key=lambda x: (-full.get(("e", ps, x[0]), 1), x[0])):
            if ("e", ps, n) in self.got:
                continue
            best, p = None, None
            for c in cev:
                if c[0] != e[0] or (c[-1],) in self.used or \
                        e[0] == "st" and (c[1] != e[1] or is_c(e[3]) and is_c(c[3]) and c[3] != e[3]) or \
                        e[0] == "call" and is_c(e[1]) and is_c(c[1]) and e[1] != c[1]:
                    continue
                if p is None:
                    p = tuple(self.m.subst(x, self.s) if isinstance(x, tuple) and x and isinstance(x[0], str) else x for x in e)
                s2 = dict(self.s)
                self.m.work += 1
                r = self.m.event(s2, p, c)
                if r is not None and (best is None or r > best[0] + 0.01):
                    best = (r, s2, c)
            if best:
                self.got["e", ps, n] = best[0]
                self.s = best[1]
                self.used.add((best[2][-1],))
                self.at.add(best[2][-1])
                self.exprs += [x for x in best[2][1:-1] if isinstance(x, tuple) and x and isinstance(x[0], str)]
            else:
                self.miss(("e", ps, n), ("e", ps, n))
                if self.spare < 0:
                    return

    def result(self, ps, v, cs, src, cv, ct):
        """Find the value the candidate returns among what the caller computes there."""
        m = self.m
        v = m.subst(v, self.s)
        item = ("r", ps)
        if trivial(v):
            return
        vals = list(cv)
        if src is not None:
            vals += self.f.blocks[src][1]
        best = None
        for x, at, place in vals:
            s2 = dict(self.s)
            r = m.uni(s2, v, x, "val")
            if r is not None and (best is None or r > best[0]):
                best = (r, s2, at, place, x)
        if v[:2] == ("op", "bool") and ct[0] == "cond" and (ct[4],) not in self.used:
            s2 = dict(self.s)
            r = m.cond(s2, v[2], ct[1])
            if r is not None and (best is None or r[1] >= best[0] - 2):
                best = (r[1], s2, ct[4], "branch", ct[1])   # (no value was made: `bool` itself is no evidence)
        if best:
            # two returns of the candidate that are one place in the caller: one fact
            self.got[item] = min(best[0], 1.0) if best[2] in self.at else best[0]
            self.s = best[1]
            self.at.add(best[2])
            self.valued = (best[4], best[2], best[3])
            self.exprs.append(best[4])
        else:
            self.miss(item, item)

    def finish(self, ps):
        """Leave out what a constant argument decided, and compare with the candidate's match of itself."""
        h = self.h
        full = h.full if h.full is not None else dict(self.got)
        self.folded, self.missing = set(), []
        if self.spare < 0 or not self.got or h.full and not self.cut and \
                sum(full.get(i, 0) for i in self.got) < 0.3 * sum(full.values()):          # too much is missing: not worth the accounts
            self.total, self.bits, self.ratio = 1.0, 0.0, 0.0
            return
        whole = sum(full.values())
        alive, todo = set(), [h.raw.entry]
        while todo:
            b = todo.pop()
            if b in alive or b not in h.raw.blocks:
                continue
            alive.add(b)
            t = h.raw.seg(b)[2]
            if t[0] == "cond":
                d = self.cut.get(b)
                if d is None:
                    d = decide(self.m.subst(h.seg(b)[2][1], self.s))
                    if d is not None:
                        self.cut[b] = d
                if d is True or d is False:
                    todo.append(t[2] if d else t[3])
                    continue
            todo += [x for x in h.raw.succ(t)]
        self.folded = {b for b, d in self.cut.items() if d in (True, False) and ("c", b) in full and b in alive}
        self.total = sum(v for i, v in full.items() if i[1] in alive and i[1] not in self.folded)
        self.got = {i: v for i, v in self.got.items() if i[1] in alive}
        self.bits = sum(min(v, full.get(i, v)) for i, v in self.got.items())
        # a part whose offsets went into a parameter (or into the caller's frame) is found all the same: it counts in
        # full for the share matched, and with what it proves for the evidence
        self.ratio = sum(full.get(i, 0) for i in self.got if i[1] not in self.folded) / self.total if self.total else 0.0
        if self.total < 0.5 * whole:                       # an argument that decides most of it away leaves too little
            self.ratio = 0.0
        self.missing = [i for i in full if i[1] in alive and i not in self.got and i[1] not in self.folded]


def trivial(v):
    """A returned value that says nothing: a constant, a parameter as it is, something left in eax."""
    return v is None or v[0] in ("c", "a") or v[0] == "k" or \
        v[:2] == ("op", "merge") or v[0] == "op" and v[1] in ("trunc", "zext", "sext") and v[3][0] == "a"


def decide(c):
    """True / False of a condition between two constants."""
    if c[0] != "cond" or c[2] != "cmp":
        return None
    if not (is_c(c[3]) and is_c(c[4])):                    # the address of a variable is not 0
        x, z = (c[3], c[4]) if is_c(c[4]) else (c[4], c[3])
        if z == C(0) and c[1] in ("e", "ne") and (x[:2] in (("a", LOCAL), ("a", "sym")) or lin(x)[1].get(ESP0) == 1):
            return c[1] == "ne"
        return None
    a, b = c[3][1], c[4][1]
    sa, sb = (x - (1 << 32) if x & 0x80000000 else x for x in (a, b))
    return {"e": a == b, "ne": a != b, "b": a < b, "ae": a >= b, "be": a <= b, "a": a > b, "l": sa < sb, "ge": sa >= sb,
            "le": sa <= sb, "g": sa > sb}.get(c[1])


# -------------------------------------------------------------------------------------------------------- hits

class Hit:
    """A walk worth reporting: helper, walk, evidence (bits after the search is paid for), ranges, kind."""

    def __init__(self, h, w, f):
        self.h, self.w = h, w
        self.evidence = w.bits - math.log2(max(1, len(f.blocks)))
        self.addrs = self.ranges = None
        self.also, self.kind, self.df, self.result, self.clash = [], "first", None, "", False


def tokens(ev, term, want_off=False):
    """What a stretch must contain for a candidate to start there: the features of its branch and of its events."""
    fs = features(ev, (), term if term[0] in ("cond", "switch") else ("end",))
    return {x for x in fs if x[0] in ("call", "cmp", "mask", "fk", "sh") or x[0] == "op" and x[1] in ("switch", "icall")}


class Search:
    def __init__(self, bits, img, min_evidence, min_ratio, second_ratio, second_evidence):
        self.m = Matcher(bits, img)
        self.min_evidence, self.min_ratio = min_evidence, min_ratio
        self.second_ratio, self.second_evidence = second_ratio, second_evidence

    def prepare(self, h):
        """The candidate against itself: every item's bits; then the parts of it a search can start from."""
        if h.full is None:
            w = self.m.match(h, h.raw, h.raw.entry, h.raw.entry)
            h.full = dict(w.got)
            h.need = {}
            for b in h.heads():
                ev, _v, t, _c = h.seg(b)
                raw = h.raw.seg(b)
                evs = [raw[0][n] for n, _e in ev]
                h.need[b] = h.resolved(tokens([], raw[2])), [h.resolved(tokens([e], ("end",))) for e in evs], t[0]
            h.feats = sorted(h.features(), key=lambda x: (x[0], isinstance(x[1], str), x[1]))
            h.solid = sum(self.m.bits(*x) for x in h.feats if x[0] in ("cmp", "mask", "fk", "sh", "call", "coef", "add"))
            h.fbits = sum(self.m.bits(*x) for x in h.feats if x[0] != "off")
        return h

    def total(self, h):
        return sum(self.prepare(h).full.values())

    def possible(self, h, feats, low=0.45):
        """Could the function with these features contain most of h?"""
        self.prepare(h)
        if h.fbits < 4:
            return True
        near = lambda c, k: (c, k) in feats or c == "cmp" and ((c, (k + 1) & M32) in feats or (c, (k - 1) & M32) in feats)
        return sum(self.m.bits(*x) for x in h.feats if x[0] != "off" and near(*x)) >= low * h.fbits

    @staticmethod
    def after(h, b):
        """The bits of the candidate's parts reached from its block b."""
        r = h.__dict__.setdefault("reach", {})
        if b not in r:
            seen, todo = set(), [b]
            while todo:
                x = todo.pop()
                if x not in seen and x in h.raw.blocks:
                    seen.add(x)
                    todo += h.raw.succ(h.raw.seg(x)[2])
            r[b] = sum(v for i, v in h.full.items() if i[1] in seen)
        return r[b]

    @staticmethod
    def pointers(h):
        """The candidate's parameters it reads memory through."""
        r = getattr(h, "ptrs", None)
        if r is None:
            r = h.ptrs = []

            def go(e):
                if isinstance(e, tuple):
                    if e and e[0] == "ld":
                        for v in lin(e[2])[1]:
                            if v[:2] == ("a", "?init") and v not in r:
                                r.append(v)
                    for x in e:
                        go(x)
            for b in h.heads():
                ev, _v, t, _c = h.seg(b)
                go(tuple(e for _n, e in ev))
                go(t[1] if len(t) > 1 else None)
        return r

    def region(self, f, b, d):
        """The features of the code at most about d branches behind block b of f."""
        d = next(x for x in (1, 3, 6, 12, 25, 1 << 30) if d <= x)
        r = f.segs.get(("r", b, d))
        if r is None:
            seen, now, r = set(), [b], set()
            for _ in range(d + 1):
                nxt = []
                for x in now:
                    if x in seen or x not in f.blocks:
                        continue
                    seen.add(x)
                    ev, vals, t, _c = f.seg(x)
                    own = f.segs.get(("f", x))
                    if own is None:
                        own = f.segs["f", x] = {y for y in features(ev, vals, t) if y[0] not in ("op", "off")}
                        own |= {("cmp", (k + e) & M32) for c, k in own if c == "cmp" for e in (1, -1)}
                    r |= own
                    nxt += f.succ(t)
                now = nxt
                if not now:
                    break
            f.segs["r", b, d] = r
        return r

    def seg_tokens(self, f, b):
        r = f.segs.get(("t", b))
        if r is None:
            ev, vals, t, _c = f.seg(b)
            tc = tokens([], t)                             # x < 7 may be written x <= 6
            tc |= {("cmp", (k + d) & M32) for c, k in tc if c == "cmp" for d in (1, -1)}
            r = f.segs["t", b] = (tc, tokens(ev, ("end",)), {v[0][1] for v in vals if v[0][0] == "op"},
                                  t[0])
        return r

    def starts(self, h, hb, f):
        """The blocks of f where the candidate's block hb could lie."""
        if "open" in f.segs:                               # our draft: it names its callees, the tokens hold addresses
            return sorted(f.blocks)
        need, evs, kind = h.need[hb]
        ev, _v, t, _c = h.seg(hb)
        need = {x for x in need if x[0] != "cmp" or x[1] not in (0,)}
        out = []
        ix = f.segs.get("ix")
        if ix is None:                                     # feature -> blocks
            ix = f.segs["ix"] = collections.defaultdict(set)
            for b in f.blocks:
                tc, te, ops, k = self.seg_tokens(f, b)
                ix["term", k].add(b)
                for x in tc:
                    ix["c", x].add(b)
                for x in te:
                    ix["e", x].add(b)
                for x in ops:
                    ix["o", x].add(b)
        among = set()
        if kind in ("cond", "switch"):
            c = set(ix["term", kind])
            for x in need:
                c &= ix["c", x]
            among |= c
        if kind == "cond" and h_bool(h, hb):
            among |= ix["o", "bool"]
        for x in evs:
            if not x:
                among = set(f.blocks)
                break
            c = None
            for y in x:
                c = set(ix["e", y]) if c is None else c & ix["e", y]
            among |= c
        if kind == "ret" and t[1] is not None and not trivial(t[1]):
            v = t[1]
            if v[0] == "op" and v[1] not in ("trunc", "zext", "sext"):
                among |= ix["o", v[1]] | (ix["term", "cond"] if v[1] == "bool" else set())
            else:
                among = set(f.blocks)
        for b in sorted(among):
            tc, te, ops, k = self.seg_tokens(f, b)
            ok = kind == k == "cond" and need <= tc or kind == k == "switch"
            if not ok and kind == "cond" and h_bool(h, hb) and "bool" in ops:
                ok = True
            if not ok and evs:
                ok = any(x <= te for x in evs)
            if not ok and kind == "ret" and t[1] is not None and not trivial(t[1]):
                v = t[1]
                ok = v[0] != "op" or v[1] in ops or v[1] in ("trunc", "zext", "sext") or v[1] == "bool" and k == "cond"
            if ok:
                out.append(b)
        return out

    def place(self, h, f, second=False):
        """[Hit] of candidate h in f, best first, no two over the same code."""
        self.prepare(h)
        heads, walks = h.heads(), []
        lo_r, lo_e = (self.second_ratio, self.second_evidence) if second else (self.min_ratio, self.min_evidence)
        slack = math.log2(max(1, len(f.blocks)))
        want = [(x, self.m.bits(*x)) for x in h.feats if x[0] != "off"] if h.fbits >= 4 and "open" not in f.segs else []
        least = (0.6 if not second else 0.4) * h.fbits
        for hb in heads:
            if hb != heads[0]:
                # what lies before it is missing: a test or two that the caller's argument decided
                if h.need[hb][2] != "cond" or self.after(h, hb) < 0.65 * sum(h.full.values()) or len(heads) < 4:
                    continue
            for b in self.starts(h, hb, f):
                if self.m.work > self.m.stop:
                    break
                if any(b in w.blocks[:1] and w.ratio > 0.95 for w in walks):
                    continue
                if want:
                    near = self.region(f, b, len(heads))
                    if sum(k for x, k in want if x in near) < least:
                        continue
                w = self.m.match(h, f, hb, b, None, lo_r)
                if w.ratio < 0.9 and (w.got or len(heads) == 1) and h.solid >= 3:                # a parameter that points to a local of the caller
                    for v in self.pointers(h):
                        x = self.m.match(h, f, hb, b, {v: ("a", LOCAL, v[2])}, lo_r)
                        if x.bits > w.bits + 1:
                            w = x
                if w.ratio >= lo_r and w.bits - slack >= lo_e:
                    walks.append(w)
        out, taken = [], []
        for w in sorted(walks, key=lambda w: (-w.bits, len(w.lost), w.blocks and -w.blocks[0])):
            if any(len(w.at & t) * 2 >= min(len(w.at), len(t)) for t in taken):
                continue
            taken.append(w.at)
            out.append(Hit(h, w, f))
        return out


def h_bool(h, b):
    t = h.seg(b)[2]
    return t[0] == "cond" and all(h.raw.seg(x)[2][0] == "ret" for x in t[2:4])


# ------------------------------------------------------------------------------------------------------- the report

class Caller:
    """The function searched, analysed with its states kept (where a value lies, what an address holds)."""

    def __init__(self, a, name, va, size, ins):
        self.a, self.name, self.va, self.size, self.ins = a, name, va, size, ins
        self.slim = Slim(a, size)
        self.where = {}
        for b, x in a.blocks.items():
            for v, at, _p in x.vals:
                self.where.setdefault(v, []).append(at)
        self.block_of = {}
        for b in a.blocks:
            for i in a._a.code[b]:
                self.block_of[i.addr] = b

    def regs(self):
        return ("eax", "ecx", "edx", "ebx", "esi", "edi", "ebp") + tuple("r%d" % k for k in range(8, 16)) * (self.a.arch == "x64")

    def named(self, r):
        return "r" + r[1:] if self.a.arch == "x64" and r[0] == "e" else r

    def slot(self, off, b):
        """Frame offset `off` as an instruction of block b would write it."""
        e = self.a.ends[b].esp
        d = self.a._a.frame(e)
        r = "rsp" if self.a.arch == "x64" else "esp"
        if d is None:
            return "[frame%+d]" % off
        return "[%s+0x%x]" % (r, off - d) if off >= d else "[%s-0x%x]" % (r, d - off)

    def text(self, e, b, depth=0, chain=()):
        """The value e the way the code around block b has it: a register, a memory operand, a constant."""
        A = self.a._a
        if e[0] == "c":
            v = e[1]
            return "%d" % v if v < 10 else "0x%x" % v if v < 0xffff0000 else "-0x%x" % ((1 << 32) - v)
        if e[0] == "k":
            return e[1]
        if e[0] == "a" and e[1] == LOCAL:
            return "a local of the caller"
        f = A.frame(e)
        if f is not None:
            return "&" + self.slot(f, b)
        if depth == 0:
            pass
        elif True:
            for x in (b,) + tuple(chain):
                for r in self.regs():
                    if A.end_value(x, r) == e or A.entry_value(x, r) == e:
                        return self.named(r)
        if e[0] == "ld":
            return "%s[%s]" % ({8: "byte ", 16: "word ", 64: "qword "}.get(e[1], ""), self.text(e[2], b, depth + 1, chain))
        if e[0] == "sum":
            c0, ts = lin(e)                                # a register that holds the variable part (a pointer)
            for x in (b,) + tuple(chain):
                for r in self.regs():
                    v = A.end_value(x, r)
                    if v is not None and v[0] in ("sum", "ld", "a") and lin(v)[1] == ts:
                        d = (c0 - lin(v)[0]) & M32
                        return self.named(r) + ("" if not d else "+0x%x" % d if d < 1 << 31 else "-0x%x" % ((1 << 32) - d))
            parts = [(("%d*" % (c if c < 1 << 31 else c - (1 << 32))) if c != 1 else "") + self.text(t, b, depth + 1, chain)
                     for c, t in e[2]]
            return "+".join(parts) + ("" if not e[1] else "+0x%x" % e[1] if e[1] < 1 << 31 else "-0x%x" % ((1 << 32) - e[1]))
        for x in (b,) + tuple(chain):
            for r in self.regs():
                if A.end_value(x, r) == e or A.entry_value(x, r) == e:
                    return self.named(r)
        if e[0] == "a":
            if e[1] == "init":
                p = e[2]
                return "%s at entry" % self.named(p) if isinstance(p, str) else "the caller's stack argument %d" % ((p[1] - 4) // 4) \
                    if p[1] >= 4 and self.a.arch == "x86" else "a local"
            if e[1] in ("ret", "fret"):
                return "the result of the call at %x" % e[2]
            if e[1] == "phi":
                p = e[2][1]
                return self.named(p) if isinstance(p, str) else self.slot(p[1], b) if p[0] == "s" else "st"
            if e[1] == "big" and depth < 4:
                return self.text(self.a.big[e], b, depth + 1, chain)
            return "?"
        if depth > 3:
            return ".."
        if e[0] == "op":
            return "%s(%s)" % (e[1], ", ".join(self.text(x, b, depth + 1, chain) if isinstance(x, tuple) else str(x)
                                               for x in e[2:] if x is not None))
        if e[0] == "cond":
            return "%s %s %s" % (self.text(e[3], b, depth + 1, chain), {"e": "==", "ne": "!=", "b": "<", "l": "<", "a": ">", "g": ">", "ae": ">=",
                                 "ge": ">=", "be": "<=", "le": "<="}.get(e[1], e[1]), self.text(e[4], b, depth + 1, chain))
        return "?"

    def ranges(self, w):
        """[(first, past the last)] of the instructions that belong to the copy."""
        bound = {v for v in w.s.values() if v[0] not in ("c",)}
        at, seen = set(w.at), set()
        last = {}                          # block -> its last matched instruction: what the copy reads it reads before that
        for x in w.at:                     # (a later load of the same place belongs to the code behind it)
            b = self.block_of.get(x)
            last[b] = max(last.get(b, 0), x)

        def go(e):
            if e in bound or e in seen or not isinstance(e, tuple) or e[0] in ("a", "c", "k"):
                return
            seen.add(e)
            for x in self.where.get(e, ()):
                if x <= last.get(self.block_of.get(x), -1):
                    at.add(x)
            for x in e[1:]:
                if isinstance(x, tuple):
                    if x and isinstance(x[0], tuple):
                        for _c, t in x:
                            go(t)
                    elif x and isinstance(x[0], str):
                        go(x)
        for e in w.exprs:
            go(e)
        out = []
        for x in sorted(at):
            end = x + self.ins[x].size
            if out and x - out[-1][1] <= 16:
                out[-1][1] = max(out[-1][1], end)
            else:
                out.append([x, end])
        return [tuple(x) for x in out]

    def twin(self, w):
        """Is most of the function this code? Then the two are more likely variants of one source than caller and inline."""
        n = sum(1 for lo, hi in self.ranges(w) for x in self.ins if lo <= x < hi)
        return n > 0.6 * len(self.ins)

    def result(self, w):
        """(text, clash) where the candidate's result goes: a register or slot, straight into a branch, nowhere seen."""
        A = self.a._a
        ex = {}
        for _ps, cs, src, v in w.exits:
            if v is not None and v[:2] == ("a", "?sym"):
                v = w.s.get(v, v)
            if v is not None and (is_c(v) or v[:2] in (("a", "?sym"), ("a", "sym"))):
                ex[(src, cs)] = v[1] if is_c(v) else v[2]
        if w.valued:
            v, at, place = w.valued
            if place == "branch":
                return "tested directly by the branch at %x" % at, False
            if place == "st":
                return "left in st(0) at %x" % at, False
            if place is None:
                return "used in place at %x" % at, False
            return "in %s at %x" % (self.slot(place[1], self.block_of[at]) if isinstance(place, tuple) else
                                    self.named(place) if place[0] != "x" else place, at), False
        if len(set(ex.values())) >= 2:
            chains = {e: ([e[0]] if e[0] is not None else []) + self.slim.seg(e[1])[3] for e in ex}
            first = next(iter(chains.values()))
            join = next((b for b in first[1:] if all(b in c[1:] for c in chains.values())), None)
            if join is None:
                t = sorted(((v, e[1]) for e, v in ex.items()), key=str)
                byv = {}
                for v, b in t:
                    byv.setdefault(v, set()).add(b)
                vs = list(byv)
                clash = bool(byv[vs[0]] & byv[vs[1]])
                return "no value made: " + ", ".join("%s goes to %s" % (v if not isinstance(v, int) or v < 1 << 31 else v - (1 << 32), "/".join("%x" % b for b in sorted(bs)))
                                                     for v, bs in byv.items()), clash
            pre = {e: c[c.index(join, 1) - 1] for e, c in chains.items()}
            slots = {("s", k) for c in chains.values() for b in c if b in A.ends for k in A.ends[b].slots}
            for place in list(self.regs()) + sorted(slots):
                ok = 0
                for e, v in ex.items():
                    x = A.end_value(pre[e], place)
                    if x is not None and x[:2] == ("op", "merge"):
                        x = x[5]
                    if x is None or not (is_c(x) and isinstance(v, int) and not (x[1] ^ v) & 0xff or
                                         isinstance(v, str) and (x[:2] == ("a", "sym") and x[2] == v or is_c(x) and x[1] > 0xffff)):
                        break
                    ok += 1
                if ok == len(ex):
                    b = pre[next(iter(ex))]
                    return "in %s from %x on" % (self.slot(place[1], b) if isinstance(place, tuple) else self.named(place), join), False
            return "both results lead to %x and no register or slot tells them apart" % join, True
        return "", False


def confidence(evidence, ratio, clash, twin=False):
    """high / medium / low (measured: docs/c2/inlinefind.md section 5)."""
    if clash or ratio < 0.8 or evidence < 14:
        return "low"
    return "high" if evidence >= 20 and ratio >= 0.95 and not twin else "medium"


def args_text(caller, hit):
    out, w, h = [], hit.w, hit.h
    b = caller.block_of.get(min(w.at)) if w.at else None
    if b is None:
        return out
    names = []
    for v, c in w.s.items():
        if v[1] != "?init":
            continue
        p = v[2]
        if isinstance(p, tuple):
            word, home = (8, 8) if caller.a.arch == "x64" else (4, 4)
            n = (p[1] - home) // word
            if n < 0:
                continue
            names.append((n + 1, "arg %d" % n, c))
        elif caller.a.arch == "x64":
            k = CF.ARGS64.index(p) if p in CF.ARGS64 else 9
            names.append((k, "arg %d (%s)" % (k, caller.named(p)) if k < 9 else p, c))
        elif p in ("ecx", "edx"):
            names.append((0, "this / ecx" if p == "ecx" else "edx", c))
        else:
            names.append((50, p, c))
    for _k, n, c in sorted(names, key=lambda x: x[:2]):
        out.append("%s = %s" % (n, caller.text(c, b, 0, w.blocks[1:3])))
    return out


def missing_text(hit):
    out = []
    for i in hit.w.missing:
        if i[0] == "c":
            out.append("the test at +%x" % (hit.h.raw.last.get(hit.h.raw.seg(i[1])[3][-1], i[1]) - hit.h.raw.entry))
        elif i[0] == "e":
            e = hit.h.raw.seg(i[1])[0][i[2]]
            out.append("the %s at +%x" % ({"st": "store", "call": "call"}.get(e[0], e[0]), (e[-1] - hit.h.raw.entry) & 0xfffff))
        else:
            out.append("the returned value")
    return out


# ------------------------------------------------------------------------------------- the project's own functions

def compile_unit(src, flags, out, keep_ob=False):
    """The object of one unit with /Ob0 behind the project's own flags (from the compile cache when it was built)."""
    import ccache, msvc
    args = ["/nologo", "/c"] + list(flags) + ([] if keep_ob else ["/Ob0"])
    k = ccache.key(src, args, ("inlinefind", c2build.name()))
    d = ccache.get(k)
    if d and os.path.exists(os.path.join(d, "o.obj")):
        return os.path.join(d, "o.obj"), ""
    os.makedirs(out, exist_ok=True)
    obj = os.path.join(out, "%s_%s.obj" % (os.path.splitext(os.path.basename(src))[0], k[:8]))
    rc, text = msvc.run("cl", args + ["/Fo" + obj, os.path.abspath(src)], capture=True, timeout=600)
    if rc or not os.path.exists(obj):
        import tsweep
        return None, tsweep.cl_errors(text)
    d = ccache.put(k, {"o.obj": obj}, {"out": text[-2000:]})
    if d:
        os.remove(obj)
        return os.path.join(d, "o.obj"), ""
    return obj, ""


def make_lib(objs, max_size, note=None):
    """{name: dict(size, raw, whole, data, spliced)} of the functions of some objects: `raw` as compiled, `whole` with
    the calls of other functions of the library replaced by their code (the inliner's nested case)."""
    code, data, out, arch = {}, {}, {}, None
    for path in objs:
        try:
            o = CF.Obj(path)
        except (ValueError, OSError) as e:
            print("inlinefind: %s: %s" % (path, e), file=sys.stderr)
            continue
        arch = o.arch
        data.update(o.data)
        for n, (_si, _off, size) in o.fns.items():
            if n in code or size > max_size * 4:
                continue
            code[n] = (o.insns(n), size)
    pops = {}
    for n, (ins, _s) in code.items():
        r = {i.ops[0][1][1] if i.ops else 0 for i in ins.values() if i.mn.startswith("ret")}
        if len(r) == 1:
            pops[n] = r.pop()
    get = lambda n: code[n][0] if n in code else None
    small = lambda n: n in code and code[n][1] <= max_size
    for n, (ins, size) in code.items():
        if size > max_size:
            continue
        a = CF.analyse(ins, 0, arch, None, pops.get, data)
        if a is None:
            continue
        r = dict(size=size, raw=Slim(a, size), whole=None, spliced=())
        ins2, used = CF.splice(get, n, small)
        if used:
            b = CF.analyse(ins2, 0, arch, None, pops.get, data)
            if b is not None:
                r["whole"], r["spliced"] = Slim(b, size), tuple(used)
        out[n] = r
    used = {x[1] for r in out.values() for s in (r["raw"], r["whole"]) if s is not None
            for ev, _v, _t, _p, _s in s.blocks.values() for e in ev for y in e[1:-1] if isinstance(y, tuple) for x in syms(y)}
    return Lib(arch, fns=out, data={k: v for k, v in data.items() if k in used})


class Lib:
    """The functions of the project's objects: id, arch, data {symbol: bytes of a constant}, sizes {name: bytes};
    functions() yields (name, dict(size, raw, whole, spliced)), read from the file one by one (together they are large)."""

    def __init__(self, arch, data, fns=None, path=None, id=None, sizes=None, missing=()):
        self.missing = list(missing)                       # units that did not compile
        self.arch, self.data, self.fns, self.path = arch, data, fns, path
        self.id, self.sizes = id or os.urandom(8).hex(), sizes or {n: r["size"] for n, r in fns.items()}

    def functions(self):
        if self.fns is not None:
            for n, r in self.fns.items():                  # the library stays in memory: hand out copies, they get stripped
                yield n, pickle.loads(pickle.dumps(r, 4))
            return
        with open(self.path, "rb") as f:
            pickle.load(f)
            for _ in self.sizes:
                n, z = pickle.load(f)
                yield n, pickle.loads(zlib.decompress(z))

    def save(self, path):
        with open(path, "wb") as f:
            pickle.dump(dict(version=VERSION, id=self.id, arch=self.arch, data=self.data, sizes=self.sizes, missing=self.missing), f, 4)
            for n, r in self.fns.items():
                pickle.dump((n, zlib.compress(pickle.dumps(r, 4), 1)), f, 4)

    @staticmethod
    def load(path):
        with open(path, "rb") as f:
            if f.read(8) == b"c2scope ":
                raise SystemExit("inlinefind: %s was made by the Rust engine: run `inlinefind.py lib` again for the Python one" % path)
            f.seek(0)
            d = pickle.load(f)
        if not isinstance(d, dict) or d.get("version") != VERSION:
            raise SystemExit("inlinefind: %s was made by another version: run `inlinefind.py lib` again" % path)
        return Lib(d["arch"], d["data"], None, path, d["id"], d["sizes"], d["missing"])


def newest(pattern, n):
    """Remove all but the n files of the pattern used last."""
    files = sorted(glob.glob(pattern), key=os.path.getmtime)
    for p in files[:-n]:
        try:
            os.remove(p)
        except OSError:
            pass


def syms(e):
    if not isinstance(e, tuple) or not e:
        return
    if e[:2] == ("a", "sym"):
        yield "sym", e[2]
        return
    for x in e:
        if isinstance(x, tuple):
            yield from syms(x)


def template_arg(t):
    """The first argument of a template as short text: `PAUmesh@rgl` -> rgl::mesh*, H -> int; `..` for one of several parts."""
    p = {"H": "int", "I": "unsigned", "M": "float", "N": "double", "D": "char", "E": "unsigned char", "_J": "__int64", "_N": "bool"}.get(t)
    m = re.fullmatch(r"(PE?[AB])?[UV](\w+(?:@\w+)*)", t)
    return p or (("const " if (m.group(1) or "").endswith("B") else "") + "::".join(reversed(m.group(2).split("@"))) + "*" * bool(m.group(1)) if m else "..")


def undecorate(n):
    m = re.match(r"\?(\w+)@\?\$(\w+)@(.*?)(?:@@|@|$)", n)
    if m:                                                  # a member of a class template: vector<rgl::mesh*>::push_back
        name, cls, rest = m.group(1), m.group(2), n[m.end(2) + 1:]
        arg = rest.split("@@")[0] if rest[:1] in "PUV" else rest[:2] if rest[:1] == "_" else rest[:1]
        return "%s<%s>::%s" % (cls, template_arg(arg), name)
    m = re.match(r"\?(\?.)?([\w$@]+?)@@", n)
    if not n.startswith("?"):
        return n.lstrip("_")
    if n.startswith("??"):
        p = [x for x in n[3:].split("@@")[0].split("@") if x]
        kind = {"0": "%s::%s", "1": "%s::~%s"}.get(n[2])
        cls = "::".join(reversed(p))
        if kind and p and "$" not in cls:
            return kind % (cls, p[0])
        ops = {"4": "operator=", "8": "operator==", "9": "operator!=", "A": "operator[]", "D": "operator*", "G": "operator-",
               "H": "operator+", "M": "operator<", "O": "operator>", "Y": "operator+=", "Z": "operator-=", "X": "operator*=",
               "R": "operator()", "C": "operator->"}
        return (cls + "::" if cls else "") + ops[n[2]] if n[2] in ops and "$" not in cls else n
    p = n[1:].split("@@")[0].split("@")
    return n if "$" in n.split("@@")[0] or not m else "::".join(reversed([x for x in p if x]))


# ------------------------------------------------------------------------------------------------------- the search

def key_of(h):
    """The candidate's code as a pattern, names left out: two functions with one key cannot be told apart."""
    out, num = [], {}

    def nm(e):
        if isinstance(e, tuple):
            if e[:1] == ("a",) and e[1] != "imp":
                return ("v", num.setdefault(e, len(num)))
            return tuple(nm(x) for x in e)
        return e
    order = {b: n for n, b in enumerate(h.heads())}
    for b in order:
        ev, _v, t, _c = h.seg(b)
        out.append([(e[0], nm(e[1:-1])) for _n, e in ev])
        out.append((t[0], nm(t[1]) if len(t) > 1 and isinstance(t[1], tuple) else None, [order.get(x) for x in t[2:4] if isinstance(x, int)] if t[0] == "cond" else []))
    return hashlib.md5(repr(out).encode()).hexdigest()


class Finder:
    def __init__(self, ix, libs=(), max_size=300, image_helpers=True, min_evidence=14.0, min_ratio=0.95, min_bits=16.0,
                 second_ratio=0.6, second_evidence=10.0, names=None):
        self.ix, self.min_bits, self.libs = ix, min_bits, list(libs)
        self.search = Search(ix.bits, ix.img, min_evidence, min_ratio, second_ratio, second_evidence)
        self.names = dict(names or {})
        by_name = {n: va for va, _s, n in ix.rows if n and not n.startswith("FUN_")}
        for va, n in self.names.items():
            by_name.setdefault(n, va)
            by_name.setdefault("_" + n, va)                # a list of plain C names
        self.by_name, self.only = by_name, None
        self.search.m.resolve = by_name.get
        data = {}
        for lib in libs:
            data.update(lib.data)
        cache = None
        if isinstance(ix, Index):                          # the candidates measured against themselves: kept
            h = hashlib.sha256(repr((ix.hash, max_size, image_helpers, min_bits, sorted(self.names.items()),
                                     [lib.id for lib in libs])).encode() +
                               open(__file__, "rb").read()).hexdigest()[:16]
            tag = "cand_%s" % os.path.basename(ix.img.path).replace("&", "_")
            cache = os.path.join(WORK, "%s_%s.pickle" % (tag, h))
        if cache and os.path.exists(cache):
            self.helpers, self.considered, self.generic = pickle.load(open(cache, "rb"))
        else:
            self.collect(libs, max_size, image_helpers, min_bits)
            if cache:
                tmp = "%s.%d" % (cache, os.getpid())
                with open(tmp, "wb") as f:
                    pickle.dump((self.helpers, self.considered, self.generic), f, 4)
                os.replace(tmp, cache)
                newest(os.path.join(WORK, tag + "_*.pickle"), 3)
        for h in self.helpers:
            h.resolve, h.data = (by_name.get, data) if h.src == "project" else ({}.get, {})
        self.inverted = collections.defaultdict(list)      # feature -> [(candidate, bits)]
        self.loose = []
        for n, h in enumerate(self.helpers):
            h.no = n
            if h.fbits < 4:
                self.loose.append(h)
                continue
            for x in h.feats:
                if x[0] != "off":
                    self.inverted[x].append((h, ix.bits(*x)))

    def possible(self, feats, low=0.6):
        """The candidates most of whose constants, callees and operations a function with these features has."""
        got = collections.Counter()
        more = {("cmp", (k + d) & M32) for c, k in feats if c == "cmp" for d in (1, -1)}
        for x in sorted(set(feats) | more, key=lambda x: (x[0], isinstance(x[1], str), x[1])):
            for h, b in self.inverted.get(x, ()):
                got[h] += b
        return self.loose + sorted((h for h, b in got.items() if b >= low * h.fbits - 1e-6), key=lambda h: h.no)

    def collect(self, libs, max_size, image_helpers, min_bits):
        """The candidates of both sources, one per code, those that would match by chance left out."""
        ix, by_name = self.ix, self.by_name
        self.helpers, keys, table = [], {}, {}
        seen, good = set(), set()

        def take(h):
            seen.add((h.src, h.name))
            k = key_of(h)
            old = keys.get(k)
            if old is None:
                # worth little: generic; worth little for its size: most of it is code that cannot be compared (the
                # building of its own locals), and what is left says nothing about the rest
                big = self.search.total(h) >= max(min_bits, 0.25 * h.size)     # (the match with itself needs h.raw's values: before strip)
                h.raw.strip(table)
                h.memo, h.segs = {}, {}
                keys[k] = h if big else False
                if big:
                    self.helpers.append(h)
                    good.add((h.src, h.name))
            elif old:
                good.add((h.src, h.name))
                if h.name != old.name and all(x.name != h.name for x in old.same):
                    h.raw = None
                    h.memo, h.segs = {}, {}
                    old.same.append(h)
        if image_helpers:
            for va, size, name in ix.rows:
                if 5 < size <= max_size and va in ix.at:
                    take(Helper(self.names.get(va) or name or "FUN_%08x" % va, va, size, "image", ix.slim(va, False)))
        for lib in libs:
            for n, r in lib.functions():
                if r["size"] > max_size or r["size"] <= 5 or re.match(r"\?\?_[EGC]|_?_\$E|\$E|_main$|_WinMain", n):
                    continue
                for s, inner in ((r["raw"], ()), (r["whole"], r["spliced"])):
                    if s is not None:
                        take(Helper(n, by_name.get(n), r["size"], "project", s, by_name.get, lib.data, inner))
        self.considered, self.generic = len(seen), len(seen - good)

    def find(self, f, va=None, name=None, size=0, feats=None, caller=None):
        """[Hit] in the Slim f (the function at va / named name). caller: its Caller, to check that the candidate's
        results are told apart there."""
        if feats is None:
            feats = {x for ev, v, t, _p, _s in f.blocks.values() for x in features(ev, v, t)}
        hits, todo, m = [], [h for h in self.possible(feats) if self.only is None or h in self.only], self.search.m
        m.work, m.stop, self.limited, self.cut_short = 0, 1 << 60, None, 0
        for n, h in enumerate(todo):
            if m.work > WORK_LIMIT:                        # said in the report, never silent
                self.limited = (n, len(todo))
                break
            if va is not None and h.va == va or h.name == name or any(x.va == va and va is not None or x.name == name for x in h.same):
                continue
            if name is not None and name in h.spliced:
                continue
            m.stop = m.work + WORK_EACH
            hits += self.search.place(h, f)
            self.cut_short += m.work > m.stop
        if caller is not None:                             # returns 1 here and 0 there, and the caller does the same after both
            hits = [x for x in hits if x.evidence >= 40 or not caller.result(x.w)[1]]
        for h in {id(x.h): x.h for x in hits}.values():    # one copy found: look again, less strictly
            have = [x for x in hits if x.h is h]
            m.stop = m.work + WORK_EACH
            for x in self.search.place(h, f, True):
                if not any(x.w.at & y.w.at for y in have):
                    x.kind = "second copy"
                    hits.append(x)
            self.cut_short += m.work > m.stop
        return self.pick(hits)

    @staticmethod
    def pick(hits):
        """One hit per place: the candidate that explains most there; the others that fit it as well go to `also`."""
        out = []
        # a part of the candidate that is not there counts twice against it: a function that calls the inlined one is
        # found over the same code with its own part missing
        worth = lambda x: x.w.bits - 2 * x.w.total * (1 - x.w.ratio)
        order = sorted(hits, key=lambda x: (-round(worth(x), 1), x.h.src != "image", x.h.name))
        for x in order:
            over = [y for y in out if len(x.w.at & y.w.at) * 2 > len(x.w.at)]
            if over:
                y = over[0]
                if worth(x) >= 0.9 * worth(y) and x.h.name not in [z.h.name for z in y.also] + [y.h.name]:
                    y.also.append(x)
                continue
            out.append(x)
        return sorted(out, key=lambda x: min(x.w.at))

    def df(self, h, stop=400):
        """In how many functions of the image the candidate's code is found (itself left out)."""
        n, m = 0, self.search.m
        self.search.prepare(h)
        for va, fs in self.ix.feat.items():
            if va == h.va or not self.search.possible(h, fs, 0.8):
                continue
            m.stop = m.work + WORK_EACH
            n += bool(self.search.place(h, self.ix.slim(va)))
            if n >= stop:
                break
        return n


def load_draft(path, func, arch):
    """(Slim, [called symbols]) of one function of our object or /FAsc listing."""
    import coff
    if coff.is_object(path):
        o = CF.Obj(path)
        n = pick_name(o.fns, func)
        ins, data = o.insns(n), o.data
    else:
        ins, n = listing_insns(path, func, arch)
        data = {}
    a = CF.analyse(ins, min(ins), arch, None, None, data)
    calls = [e[1][2] for x in a.blocks.values() for e in x.events if e[0] == "call" and e[1][:2] == ("a", "sym")]
    return Slim(a, len(ins)), calls, n


class Source:
    """What a draft's unit says: calls (source_calls), unit (the functions with a body in its /Ob0 object)."""

    def __init__(self, path, func):
        self.calls, self.unit = source_calls(path, func), set(CF.Obj(path).fns)


def source_calls(path, func):
    """Every function that `func` calls in an /Ob0 object, directly or through one with a body there."""
    o = CF.Obj(path)
    if func not in o.fns:
        raise SystemExit("%s has no %s" % (path, func))
    seen, todo = set(), [func]
    while todo:
        n = todo.pop()
        for i in o.insns(n).values() if n in o.fns else ():
            if i.mn in ("call", "jmp") and i.ops and i.ops[0][0] == "i" and i.ops[0][1] and i.ops[0][1][:2] == ("a", "sym"):
                t = i.ops[0][1][2]
                if t not in seen:
                    seen.add(t)
                    todo.append(t)
    return seen


def slim_json(s):
    """A Slim as the Rust engine reads it (crates/inlinefind/src/replay.rs)."""
    return dict(entry=s.entry, arch=s.arch, size=s.size, balanced=s.balanced, big=list(s.big.values()),
                blocks=[[b, e, v, t, p, x, s.last[b]] for b, (e, v, t, p, x) in s.blocks.items()])


def pick_name(names, func):
    if func in names:
        return func
    hit = [n for n in names if func and (func in n or undecorate(n) == func)]
    exact = [n for n in hit if undecorate(n) == func]
    hit = exact or hit
    if len(hit) != 1:
        raise SystemExit("inlinefind: --func %s: %s" % (func, "matches " + ", ".join(sorted(hit)[:6]) if hit else "not found"))
    return hit[0]


def listing_insns(path, func, arch):
    """A /FAsc listing's function: its code bytes, the relocated fields by the symbols in the text."""
    import c2trace
    from judge import _listing_symbol
    text = open(path, errors="replace").read()
    i, j = c2trace.listing_proc(text, func)
    code, rel, buf, off = bytearray(), {}, [], 0
    for ln in text[i:j].splitlines():
        m = re.match(r"(?:\s+([0-9a-f]{5}))?\t([0-9a-f]{2}(?: [0-9a-f]{2})*) *(?:\t+ (\w+)\s*(.*))?$", ln)
        if not m:
            continue
        if m.group(1):
            buf, off = [], int(m.group(1), 16)
            if off < len(code):
                break                                      # funclets start again from 0
        buf += m.group(2).split()
        if m.group(3):
            raw = bytes.fromhex("".join(buf))
            code.extend(b"\xcc" * (off - len(code)) + raw)
            ops = re.sub(r"\s*;.*", "", m.group(4))
            s = _listing_symbol(ops)
            if s and not s.startswith("$") and len(raw) >= 5:
                import capstone
                d = next(CF._capstone(arch).disasm(raw, 0), None)
                if d is not None:
                    at = d.imm_offset if m.group(3) in ("call", "jmp") or re.search(r"\bOFFSET\b", ops) and d.imm_size == 4 \
                        else d.disp_offset if d.disp_size == 4 else d.imm_offset
                    if at:
                        rel[off + at] = add(("a", "sym", s), C(int.from_bytes(raw[at:at + 4], "little")))
    if not code:
        raise SystemExit("inlinefind: %s: no code bytes for %s (a /FAsc listing or an object is needed)" % (path, func))
    return CF.decode(bytes(code), 0, arch, rel), re.match(r"(\S+)", text[i:]).group(1)


def draft_state(finder, hits, draft):
    """{helper: text} what the draft has of each reported candidate."""
    f, calls, _n = draft
    f.segs["open"] = True
    out = {}
    for x in hits:
        h = x.h
        if h in out:
            continue
        group = [h] + h.same + [y.h for y in x.also] + [z for y in x.also for z in y.h.same]
        names, vas = {g.name for g in group}, {g.va for g in group if g.va}
        want = sum(y.h is h for y in hits)
        ncall = sum(c in names or finder.by_name.get(c) in vas for c in calls)
        sub = Search(finder.ix.bits, finder.ix.img, 6.0, 0.75, 0.5, 6.0)
        sub.m.resolve = finder.by_name.get
        have = sub.place(h, f, False)
        if have:
            more = [y for y in sub.place(h, f, True) if not any(y.w.at & z.w.at for z in have)]
            have += more
        n = len(have)
        if n >= want:
            out[h] = (n, ncall, "the draft has the same code" + (" %d times" % n if n > 1 else ""))
        elif ncall:
            out[h] = (n, ncall, "the draft CALLS it (%d call%s)%s" % (ncall, "s" * (ncall > 1), ", and has %d inlined" % n if n else ""))
        elif n:
            out[h] = (n, 0, "the draft has %d of the %d copies" % (n, want))
        else:
            out[h] = (0, 0, "the code of %s is here; the draft has no such code" % undecorate(h.name))
    return out


def family(n):
    """What the instances of one template have in common: "?push_back@?$vector" of vector<A> and vector<B>, "??$copy"."""
    m = re.match(r"\?\?\$\w+|\?[\w$]+@\?\$\w+|\?\?[0-9A-Z_]\?\$\w+", n)
    return m and m.group(0)


def source_twin(finder, f, x, source, names):
    """The function the draft's source calls that is a twin of hit x: another instance of a template that fits the place (names:
    all that do), or one whose code lies there under looser limits. Their own callees differ, so they are no "fits as well".
    (name, address) or None."""
    fam = {family(n) for n in names} - {None}
    n = min((n for n in source.calls if family(n) in fam), default=None)
    if n is not None:
        return n, finder.by_name.get(n)
    s = Search(finder.ix.bits, finder.ix.img, 3.0, 0.5, 0.5, 3.0)
    s.m.resolve, best = finder.by_name.get, None
    for h in finder.helpers:
        n = next((g for g in [h] + h.same if g.name in source.calls), None)
        if n is None or h is x.h or not 0.6 * x.h.size <= h.size <= 1.7 * x.h.size:
            continue
        s.m.stop = s.m.work + WORK_EACH
        k = max([len(y.w.at & x.w.at) for y in s.place(h, f)] or [0])
        if k * 2 > len(x.w.at) and (best is None or k > best[0]):
            best = (k, n)
    return best and (best[1].name, best[1].va)


def shown_name(names, source):
    """Of the names that fit a place, the one to show: what the draft's source calls, what its unit has, a library template."""
    for s in (source.calls, source.unit) if source else ():
        for n in names:
            if n in s:
                return n
    return next((n for n in names if "@std@@" in n), names[0])


def describe(finder, caller, hits, with_df=True, draft=None, source=None):
    """JSON-able rows of the hits. source: the draft's Source."""
    rows = []
    state = draft_state(finder, hits, draft) if draft else {}
    dfs = {}
    for x in hits:
        h = x.h
        if with_df and h not in dfs:
            dfs[h] = finder.df(h)
        res, clash = caller.result(x.w)
        rng = caller.ranges(x.w)
        twin = caller.twin(x.w)
        same = [(g.name, g.va, g.src) for g in h.same + [y.h for y in x.also] + [z for y in x.also for z in y.h.same]]
        r = dict(helper=h.name, va=h.va, size=h.size, source=h.src, kind=x.kind, ranges=rng, args=args_text(caller, x), result=res,
                 bits=round(x.w.bits, 1), evidence=round(x.evidence, 1), ratio=round(x.w.ratio, 3), missing=missing_text(x),
                 folded=len(x.w.folded), confidence=confidence(x.evidence, x.w.ratio, clash, twin), twin=twin, also=list(dict.fromkeys(same)),
                 spliced=list(h.spliced))
        if with_df:
            r["others"] = dfs[h]
        if draft:
            r["draft_inlined"], r["draft_calls"], r["draft"] = state[h]
        if source is not None:
            r["source_has"] = h.name in source.calls or any(s[0] in source.calls for s in same)
            t = None if r["source_has"] or r["confidence"] != "high" else source_twin(finder, caller.slim, x, source, [h.name] + [s[0] for s in same])
            if t:
                r["source_twin"] = t[0]
                r["twin_calls"] = sum(c == t[0] or t[1] is not None and finder.by_name.get(c) == t[1] for c in draft[1])
            # (the linker folds equal code: a call of any of these may be this one)
            vas = {h.va} | {s[1] for s in same} | ({t[1]} if t else set())
            r["original_calls"] = sum(e[0] == "call" and is_c(e[1]) and e[1][1] in vas for b in caller.slim.blocks.values() for e in b[0])
        r["shown"] = shown_name([r[k] for k in ("source_twin",) if k in r] + [h.name] + [s[0] for s in same], source)
        rows.append(r)
    return rows


# In how many percent of the high reports in byte-exact functions the source calls the helper; where it does not, writing the
# code out gave the same bytes. Mount & Blade, 2,491 functions (docs/c2/inlinefind.md 5): size up to -> one copy, several.
CALLS = ((25, 26, 15), (40, 31, 40), (60, 27, 32), (1 << 30, 27, 45))
CALLS_LIBRARY = 85


def call_share(helper, size, copies):
    if "@std@@" in helper:
        return CALLS_LIBRARY
    return next(x[2 if copies > 1 else 1] for x in CALLS if size <= x[0])


def show_rows(rows, d):
    """The hits as text. d: name, va, size, blocks of the function; limited, cut_short; searched, generic."""
    print("%s at %x, %d bytes, %d blocks: the code of known functions is there at %d place%s" %
          (undecorate(d["name"]) or "function", d["va"], d["size"], d["blocks"], len(rows), "" if len(rows) == 1 else "s"))
    n, seen = collections.Counter(r["helper"] for r in rows), collections.Counter()
    for r in rows:
        seen[r["helper"]] += 1
        copy = "   copy %d of %d%s" % (seen[r["helper"]], n[r["helper"]], ", compiled differently: less of it found" if r["kind"] != "first" else "") \
            if n[r["helper"]] > 1 else ""
        nm = undecorate(r["shown"])
        same = [s for s in [[r["helper"], r["va"], r["source"]]] + r["also"] if s[0] != r["shown"]]
        twin = next((s for s in same if s[2] != r["source"]), None)
        where = ("0x%x, " % r["va"] if r["va"] else "") + "%d bytes%s" % (r["size"], "" if r["source"] == "image" else ", project")
        if twin:
            where += "; = %s%s" % (undecorate(twin[0]), " at 0x%x" % twin[1] if twin[1] and not r["va"] else "")
        print("\n%s  %s (%s)%s" % (", ".join("%x..%x" % tuple(t) for t in r["ranges"]), nm, where, copy))
        if r["args"]:
            print("    " + "; ".join(r["args"]))
        if r["result"]:
            print("    result " + r["result"])
        print("    confidence %s: %d%% of the candidate matched, %.0f bits of evidence%s%s" %
              (r["confidence"], round(100 * r["ratio"]), r["evidence"],
               "; also in %s%d other function%s of the image" % ("over " if r["others"] >= 400 else "", r["others"], "s" * (r["others"] != 1))
               if "others" in r else "", "; %d test(s) decided by a constant argument" % r["folded"] if r["folded"] else ""))
        print("    the source calls it, going by byte-exact code elsewhere: in %d%% of such places" % call_share(r["helper"], r["size"], n[r["helper"]]))
        if r["twin"]:
            print("    most of this function is that code: perhaps two variants of one source, no inlined call")
        if r["missing"]:
            print("    not found: " + ", ".join(r["missing"][:6]))
        rest = [s for s in same if s is not twin]
        if rest:
            print("    fits as well: " + ", ".join(undecorate(s[0]) + (" 0x%x" % s[1] if s[1] else "") for s in rest[:5]) +
                  (" and %d more" % (len(rest) - 5) if len(rest) > 5 else ""))
        if r.get("draft"):
            print("    draft: " + r["draft"])
    if d["limited"]:
        print("\nLIMIT: the search stopped after %d of %d possible candidates (%d steps)" % (*d["limited"], WORK_LIMIT))
    if d["cut_short"]:
        print("\nLIMIT: %d candidate(s) not tried at every place (%d steps each)" % (d["cut_short"], WORK_EACH))
    print("\n%d candidates searched, %d more left out as too generic (they would match by chance)" % (d["searched"], d["generic"]))


def load_libs(paths, max_size):
    return [make_lib([p], max_size) if p.lower().endswith((".obj", ".o")) else Lib.load(p) for p in paths]


# ------------------------------------------------------------------------------------------------- a list of leads

def read_scan(path):
    """({va: row}, the last line) of a `scan`."""
    rows, last = {}, {}
    for ln in open(path):
        r = json.loads(ln)
        if "va" in r:
            rows[r["va"]] = r
        else:
            last = r
    return rows, last


CALLED = "calls it"             # another kind of lead: an inlining difference
FORM = "in other instructions"  # and another: the same is computed there, compiled to something else
HAS = ("nothing", "some copies", "a call", "the same code")


def differing(image, va, size, obj, func):
    """The original's instructions that the draft does not have (neartriage's alignment): {address: True where
    more than registers and slots differs}; an instruction only the draft has counts at the original's instruction before it."""
    import neartriage as N, tsweep
    va |= CF.Img(image).base64 & ~M32                      # (a scan gives the low 32 bits)
    a, (b, _n) = N.read_orig(image=image, va=va, size=size), N.read_draft(obj, func)
    va0 = getattr(a, "va0", None)
    rng = [tsweep.address_range(x, va0) for x in (b, a)]
    rng = rng[0][:2] + (rng[0][2] | rng[1][2],)
    A, B = N.side(a, va0, rng), N.side(b, va0, rng)
    fr = A.frame_reg or B.frame_reg
    if A.frame_reg != B.frame_reg:
        N.set_shapes(A, fr), N.set_shapes(B, fr)
    pairs, missing, extra = N.align(A, B)
    at = {j: i for i, j in pairs}
    out = {i: A[i].mid != B[j].mid for i, j in pairs if A[i].key != B[j].key}
    out.update(dict.fromkeys(missing, True))
    for j in extra:
        k = next((at[x] for x in range(j - 1, -1, -1) if x in at), 0)
        out[k] = True
    return {A[i].va & M32: x for i, x in sorted(out.items()) if A[i].va is not None}


def leads_of(rows):
    """{(va, helper): lead}: high confidence hits of the rows compared with a draft whose source does not call the helper, or
    where it does and the draft's code has a call left that the original inlined (has: CALLED), or not that code (FORM)."""
    out = {}
    for va, r in rows.items():
        if "error" in r or "not_compared" in r:
            continue
        by = {}
        for h in r["hits"]:
            left = h.get("twin_calls", 0) if "source_twin" in h else h.get("draft_calls", 0) if h.get("source_has") else 0
            left = left > h.get("original_calls", 0)       # (some calls the original has as well)
            source = h.get("source_has") or "source_twin" in h
            if h["confidence"] == "high" and not h["twin"] and "draft" in h:
                by.setdefault(h["helper"], []).append((h, CALLED if left else FORM if source else None))
        for k, hs in by.items():
            kinds, hs = {t for _h, t in hs}, [h for h, _t in hs]
            have = max(h["draft_inlined"] for h in hs)
            if CALLED not in kinds and FORM in kinds and have >= len(hs) and not any("source_twin" in h for h in hs):
                continue                                   # the source calls this very function, and its code is there
            has = CALLED if CALLED in kinds else FORM if FORM in kinds else "a call" if any(h["draft_calls"] for h in hs) else HAS[3] if have >= len(hs) else HAS[1] if have else HAS[0]
            out[va, k] = dict(row=r, hits=hs, have=have, has=has, evidence=max(h["evidence"] for h in hs))
    return out


def why_gone(key, new_rows):
    """Why a lead of an earlier scan is none now: (class, words). The classes are kept apart: only the first is a finding."""
    va, helper = key
    r = new_rows.get(va)
    if r is None:
        return "skipped", "the row is not in this scan"
    if "error" in r or "not_compared" in r:
        return "skipped", r.get("error") or r["not_compared"]
    hs = [h for h in r["hits"] if h["helper"] == helper or helper in [s[0] for s in h["also"]]]
    if any(h.get("source_has") or "source_twin" in h for h in hs):
        return "draft", "the draft's source calls it%s" % (" (as %s)" % undecorate(hs[0]["source_twin"]) if "source_twin" in hs[0] else " now")
    if hs and hs[0]["helper"] != helper and hs[0]["confidence"] == "high":
        return "renamed", "reported as %s, the same code" % undecorate(hs[0]["helper"])
    return "rule", "reported with %s confidence, %.0f bits" % (hs[0]["confidence"], hs[0]["evidence"]) if hs else "not reported"


def source_body(text, func):
    """The text between the braces of every definition of `func` (Class::name or name) in a source file, comments and strings
    blanked; "" when there is none (a macro made it, or it is defined inside its class under a bare name: then that)."""
    text = re.sub(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'', " ", text, flags=re.S)
    parts = func.split("::")
    for name in dict.fromkeys(("::".join(parts[-2:]), parts[-1])):
        out = []
        for m in re.finditer(r"(?<![\w~])%s\s*\(" % r"\s*::\s*".join(map(re.escape, name.split("::"))), text):
            i, deep = m.end(), 1
            while i < len(text) and deep:
                deep += {"(": 1, ")": -1}.get(text[i], 0)
                i += 1
            k = re.match(r"[^;{}()=]*(?::(?!:)[^;{}]*)?\{", text[i:])   # (const, a constructor's initialisers)
            if not k:
                continue
            i = b = i + k.end()
            deep = 1
            while i < len(text) and deep:
                deep += {"{": 1, "}": -1}.get(text[i], 0)
                i += 1
            out.append(k.group() + text[b:i])
        if out:
            return "\n".join(out)
    return ""


def named_in(body, names):
    """The functions of `names` (decorated) whose bare name is called in a source text."""
    out = []
    for n in names:
        b = undecorate(n).split("::")[-1]
        if re.fullmatch(r"\w+", b) and re.search(r"(?<!\w)%s\s*(?:<[^<>;()]*>)?\s*\(" % b, body):
            out.append(undecorate(n))
    return list(dict.fromkeys(out))


def leads_main(argv):
    ap = argparse.ArgumentParser(prog="inlinefind.py leads")
    ap.add_argument("scan", help="the output of `scan --drafts` (its drafts with ob0)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--against", help="an earlier scan: list what is new and what is gone, and why")
    ap.add_argument("--title", default="Helpers inlined in the original whose draft lacks them")
    ap.add_argument("--note", action="append", default=[], help="a line for the head of the file")
    ap.add_argument("--image", help="with --drafts: put the leads first at whose place draft and original differ")
    ap.add_argument("--drafts", help="the drafts of the scan")
    ap.add_argument("--source", metavar="DIR", help="with --drafts: the project's folder (their `unit` is relative to it); say where the "
                    "row's own source names the helper, or a function that fits as well")
    a = ap.parse_args(argv)
    if a.source and not a.drafts:
        ap.error("--source needs --drafts")
    rows, last = read_scan(a.scan)
    leads = leads_of(rows)
    apart, cannot = {}, {}                                 # row -> its differing instructions; why a row's are not known
    if a.image and a.drafts:
        ds = {"%08x" % (int(r["va"], 16) & M32): r for r in map(json.loads, open(a.drafts))}
        for va in sorted({k[0] for k in leads}):
            try:
                apart[va] = differing(a.image, int(va, 16), rows[va]["size"], ds[va]["obj"], ds[va]["func"])
            except (Exception, SystemExit) as e:
                cannot[va] = "%s: %s" % (type(e).__name__, e)
                print("inlinefind: %s: draft and original not aligned: %s" % (va, cannot[va]), file=sys.stderr)
    for (va, _h), x in leads.items():
        there = None if va not in apart else [k for i, k in apart[va].items() if any(lo <= i < hi for h in x["hits"] for lo, hi in h["ranges"])]
        x["diff"] = None if there is None else len(there)
        x["form"] = sum(there or ())
        if x["diff"] == 0 and x["has"] != CALLED:                                 # nothing to gain there, whatever the source says
            x["has"] = HAS[3]
        elif x["has"] == HAS[3] and x["form"]:
            x["has"] = FORM
        elif x["has"] == FORM and there is not None and not x["form"]:
            x["has"] = HAS[3]                                                     # registers and slots only
    unread = []
    if a.source:
        ds, texts = {"%08x" % (int(r["va"], 16) & M32): r for r in map(json.loads, open(a.drafts))}, {}
        for (va, k), x in leads.items():
            u = ds.get(va, {}).get("unit") or ""
            if u not in texts:
                p = os.path.join(a.source, u)
                texts[u] = open(p, errors="replace").read() if u and os.path.isfile(p) else None
            body = source_body(texts[u], undecorate(x["row"]["name"])) if texts[u] else ""
            if not body:
                unread.append(va)
            x["named"] = named_in(body, [k] + [n for h in x["hits"] for n in [h.get("shown", k)] + [s[0] for s in h["also"]]])
    cell = lambda t: str(t).replace("|", "/").replace("\n", " ")

    def short(n, k=80):
        n = undecorate(n)
        return n if len(n) <= k else n[:k - 3] + "..."

    def line(key):
        x = leads[key]
        r, h = x["row"], x["hits"][0]
        d = "?" if x["diff"] is None else "%d of %d" % (x["diff"], len(apart[key[0]]))
        name = h.get("shown", key[1])
        also = [s for s in [[key[1], h["va"]]] + h["also"] if s[0] != name]
        if x["has"] == CALLED:
            n = max(y.get("twin_calls", 0) if "source_twin" in y else y["draft_calls"] for y in x["hits"])
            d += "; the draft calls %s %d time%s, the original %d" % (short(h.get("source_twin", name)), n, "s" * (n > 1), h["original_calls"])
        have = "%d of %d" % (x["have"], len(x["hits"])) + ("; the source names " + ", ".join(x["named"][:3]) if x.get("named") else "")
        return "| %s | %s | %s | %s | %s | %.0f, %d%% | %s | %s | %s |" % tuple(cell(t) if isinstance(t, str) else t for t in (
            r["va"], short(r["name"]), short(name) + (" (0x%x)" % h["va"] if h["va"] and name == key[1] else ""), d, have, x["evidence"],
            call_share(key[1], h["size"], len(x["hits"])),
            "; ".join(", ".join("%x..%x" % tuple(t) for t in y["ranges"][:4]) for y in x["hits"][:6]), "; ".join(h["args"])[:200],
            ", ".join(short(s[0], 50) for s in also[:4]) + (" and %d more" % (len(also) - 4) if len(also) > 4 else "")))
    head = ["| row | function | helper | differing instructions there, of the row's | draft has | bits, calls | where | arguments of the first copy | fits as well |", "|---" * 9 + "|"]
    # first what can close a row: a place where the two differ, and the larger part of what differs
    gain = lambda k: (leads[k]["diff"] or 0) / max(1, len(apart.get(k[0], ())))
    order = sorted(leads, key=lambda k: (-gain(k), -leads[k]["evidence"], k))
    library = lambda k: "@std@@" in k[1] or "$" in k[1]
    miss, units = last.get("not_compared", []), last.get("missing_units", [])
    out = ["# " + a.title, ""]
    if miss or units:                                      # first of all: what this list cannot say
        out += ["**INCOMPLETE: %d rows were not compared, %d units are not in the library.**" % (len(miss), len(units)), ""]
        by = collections.defaultdict(list)
        for r in miss:
            by[r["unit"] or "(no unit named)", r["why"]].append(r["va"])
        out += ["- %d rows skipped: %s: %s (%s)" % (len(v), u, cell(w), ", ".join(v)) for (u, w), v in sorted(by.items(), key=lambda x: -len(x[1]))]
        out += ["- not in the library, it did not compile: %s" % u for u in units] + [""]
    lim = [v for v, r in rows.items() if r.get("limited")]
    out += ["%d rows compared. **This code is there; whether the original called the function is not known.** In byte-exact functions the source calls the "
            "helper at such a place in the share given beside the bits (\"calls\"); in the rest, writing the code out gave the same bytes. Untested: no "
            "draft was compiled with the call. High confidence only. \"fits as well\": other functions with the same code, which the binary cannot "
            "tell apart." % (len(rows) - len(miss)),
            "", "**A lead says where to look.** The exact form of the inline body (a named local or a direct return) can decide the match: try both "
            "forms before dropping a lead.", ""] + a.note
    if apart:
        out += ["Ordered by how much of what differs between draft and original (neartriage's alignment) lies at the place."]
    if unread:
        out += ["No definition of the row found in its unit, so not checked for the helper's name: " + ", ".join(sorted(set(unread)))]
    if cannot:
        out += ["Not aligned, so without that order: " + ", ".join(sorted(cannot))]
    if lim:
        out += ["The search stopped early (work limit) in: " + ", ".join(lim)]
    parts = (("Not in the draft in any form, or not in every place", lambda k: leads[k]["has"] in HAS[:3] and not library(k)),
             ("The same, library templates", lambda k: leads[k]["has"] in HAS[:3] and library(k)),
             ("An inlining difference: the original has the code here, the draft calls the function (or its twin, a template for another type)",
              lambda k: leads[k]["has"] == CALLED),
             ("The draft computes the same here, in other instructions (not registers only): the form of the inline body is the lead",
              lambda k: leads[k]["has"] == FORM),
             ("The draft has this code (at most registers and stack slots differ there)", lambda k: leads[k]["has"] == HAS[3]))
    for n, (t, f) in enumerate(parts, 1):
        ks = [k for k in order if f(k)]
        out += ["", "## %d. %s (%d)" % (n, t, len(ks)), ""] + head + [line(k) for k in ks]
    if a.against:
        old_rows, _l = read_scan(a.against)
        old = leads_of(old_rows)
        new, gone = [k for k in order if k not in old], sorted((k for k in old if k not in leads), key=lambda k: (-old[k]["evidence"], k))
        out += ["", "## New since the earlier list (%d)" % len(new), ""] + head + [line(k) for k in new]
        moved = [k for k in order if k in old and old[k]["has"] in HAS[:3] and leads[k]["has"] in (HAS[3], FORM)]
        out += ["", "## Was listed as not in the draft, and the draft has it (%d)" % len(moved), ""] + [
            "- %s %s: %s" % (k[0], short(leads[k]["row"]["name"]), short(k[1])) for k in moved]
        why = {k: why_gone(k, rows) for k in gone}
        for c, t in (("rule", "Gone: compared again, and no longer reported"), ("renamed", "Gone from this name: the same code under another"),
                     ("draft", "Gone: the draft has it now"), ("skipped", "NOT KNOWN: the row was not compared this time")):
            ks = [k for k in gone if why[k][0] == c]
            out += ["", "## %s (%d)" % (t, len(ks)), ""] + ["- %s %s: %s (%.0f bits before): %s" % (
                k[0], short(old[k]["row"]["name"]), short(k[1]), old[k]["evidence"], why[k][1]) for k in ks]
    open(a.out, "w").write("\n".join(out) + "\n")
    print("%s: %d leads from %d rows%s" % (a.out, len(leads), len(rows) - len(miss), "; %d rows NOT compared" % len(miss) if miss else ""))
    return INCOMPLETE if miss or units else 0


def read_names(paths):
    """{va: name} of files with `VA NAME ...` lines (`#` starts a comment)."""
    out = {}
    for p in paths:
        for ln in open(p, errors="replace"):
            m = re.match(r"(?:0x)?([0-9a-fA-F]{5,8})\s+(\S+)", ln)
            if m:
                out.setdefault(int(m.group(1), 16), m.group(2).split("lib_crt::")[-1])
    return out


def read_vas(path):
    return [int(x.split()[0], 16) & M32 for x in open(path) if x.strip() and not x.startswith("#")]


def object_calls(path):
    """{function: Counter of the functions its code calls or jumps to} of an object."""
    import coff
    ob, out = coff.Object(path), {}
    for name, si, off, size in ob.functions:
        d, c = ob.sections[si]["data"], collections.Counter()
        for r in ob.sections[si]["relocs"]:
            if off < r[0] < off + size and d[r[0] - 1] in (0xe8, 0xe9):
                c[ob.names[r[1]]] += 1
        out[name] = c
    return out


def expanded_main(argv):
    """inlinefind.py expanded --image EXE --functions LIST --drafts FILE --out FILE: the other way round: helpers the original
    CALLS and the draft expands. From the original's direct calls, the draft's object, and its /Ob0 object, which still calls
    everything the source names; a helper reached only through another one the draft expands is said so."""
    ap = argparse.ArgumentParser(prog="inlinefind.py expanded", description=expanded_main.__doc__)
    ap.add_argument("--image", required=True)
    ap.add_argument("--functions", required=True, help="with names (decorated, as in the objects)")
    ap.add_argument("--drafts", required=True, help="as for scan, with ob0")
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    import capstone
    img, rows = CF.Img(a.image), read_list(a.functions)
    name = {va & M32: n for va, _s, n in rows if n}
    size = {va & M32: s for va, s, _n in rows}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if img.arch == "x64" else capstone.CS_MODE_32)

    def calls(va):
        c, lo = collections.Counter(), va & M32
        for i in md.disasm(img.read(va, size[lo]), lo):
            if i.mnemonic in ("call", "jmp") and re.fullmatch(r"0x[0-9a-f]+", i.op_str):
                t = int(i.op_str, 16) & M32
                if not lo <= t < lo + size[lo] and t in size:
                    c[t] += 1
        return c
    every = collections.Counter()
    for va in size:
        every.update(calls(va))
    cache, found, left = {}, [], []
    get = lambda p: cache.setdefault(p, object_calls(p)) if p not in cache else cache[p]
    drafts = [json.loads(x) for x in open(a.drafts) if x.strip()]
    for d in drafts:
        va = int(d["va"], 16) & M32
        try:
            o2, ob0 = get(d["obj"])[d["func"]], get(d["ob0"])
            src = ob0[d["func"]]
        except (KeyError, OSError, ValueError) as e:
            left.append((d["va"], d.get("unit", ""), d.get("error") or "%s: %s" % (type(e).__name__, e)))
            continue
        for t, n in calls(va).items():
            x = name.get(t)
            if not x or o2[x] >= n:
                continue
            if src[x] <= o2[x] and src[x]:         # every call the source has is a call: it has fewer, nothing was expanded
                continue
            seen, todo, via = {d["func"]}, [(d["func"], None)], None
            while todo and via is None:             # through helpers the draft expands as well
                f, first = todo.pop(0)
                for y in ob0.get(f, ()):
                    if y == x:
                        via = first or ""
                        break
                    if y not in seen and not o2[y] and y in ob0:
                        seen.add(y)
                        todo.append((y, first or y))
            if via is not None:
                found.append((d["va"], undecorate(d["func"]), undecorate(x), "%x" % t, size[t], n, o2[x], src[x], undecorate(via) if via else "", every[t], d.get("unit", "")))
    by = collections.Counter(r[3] for r in found)
    found.sort(key=lambda r: (-by[r[3]], r[3], r[0]))
    with open(a.out, "w") as f:
        f.write("# Helpers the original calls and the draft expands\n\nMade by c2scope `inlinefind.py expanded`: %d places in %d of %d rows, %d helpers. Ordered by "
                "how many rows the helper stands in: one that is a call everywhere in the original was not visible there, or not inline.\n\n" % (
                    len(found), len({r[0] for r in found}), len(drafts), len(by)))
        for x in left:
            f.write("- not compared: %s %s: %s\n" % x)
        f.write("\n| helper | bytes | calls in the whole image | row | function | original calls it | draft calls it | the source names it | through | unit |\n|" + "---|" * 10 + "\n")
        for va, fn, x, t, sz, n, m, k, via, al, unit in found:
            f.write("| %s (0x%s) | %d | %d | %s | %s | %d | %d | %d | %s | %s |\n" % (x, t, sz, al, va, fn, n, m, k, via, unit))
    print("%s: %d places in %d rows, %d helpers; %d rows not compared" % (a.out, len(found), len({r[0] for r in found}), len(by), len(left)))
    return 3 if left else 0


def main_rust(cmd, a):
    args = ["--image", a.image, "--functions", a.functions]
    if cmd == "index":
        rust(["index"] + args)
        return 0
    for k in ("lib", "names"):
        for x in getattr(a, k):
            args += ["--" + k, x]
    args += ["--allow-missing"] * a.allow_missing + ["--max-size", a.max_size, "--min-evidence", a.min_evidence, "--min-ratio", a.min_ratio] + \
        ["--no-image-helpers"] * a.no_image_helpers + (["--only", a.only] if a.only else [])
    if cmd == "scan":
        for k in ("vas", "drafts"):
            if getattr(a, k):
                args += ["--" + k, getattr(a, k)]
        rc = rust(["scan"] + args + ["--df"] * a.df + ["--out", a.out])[0]
        hits = [json.loads(x) for x in open(a.out)]
        print("%s: %d hits in %d functions; %d candidates searched, %d too generic" % (
            a.out, sum(len(r.get("hits", ())) for r in hits), len(hits) - 1, hits[-1]["searched"], hits[-1]["generic"]))
        return rc
    args += ["--va", a.va + (":%d" % a.size if a.size else ""), "--df"]
    tmp = None
    if a.draft:
        import coff
        draft = a.draft
        if not coff.is_object(draft):                      # a listing is read here
            if not a.func:
                raise SystemExit("inlinefind: --draft LISTING needs --func")
            s, calls, _n = load_draft(draft, a.func, CF.Img(a.image).arch)
            os.makedirs(WORK, exist_ok=True)
            draft = tmp = os.path.join(WORK, "draft_%d.slim.json" % os.getpid())
            json.dump(dict(slim=slim_json(s), calls=calls), open(tmp, "w"))
        args += ["--draft", draft] + (["--func", a.func] if a.func else [])
    try:
        rc, text = rust(["scan"] + args, True)
        lines = [json.loads(x) for x in text.splitlines()]
    finally:
        if tmp:
            os.remove(tmp)
    d = lines[0]
    if "error" in d:
        raise SystemExit("inlinefind: " + d["error"])
    if a.json:
        print(json.dumps(d))
    else:
        show_rows(d["hits"], dict(d, va=int(d["va"], 16), searched=lines[-1]["searched"], generic=lines[-1]["generic"]))
        if "not_compared" in d:
            print("\nNOT COMPARED with the draft: " + d["not_compared"])
    return rc if "not_compared" in d else 0                # (units missing from the library are named; `lib` has failed for them)


def main(argv):
    if argv[:1] == ["leads"]:
        return leads_main(argv[1:])
    if argv[:1] == ["expanded"]:
        return expanded_main(argv[1:])
    own, cl = (argv[:argv.index("--")], argv[argv.index("--") + 1:]) if "--" in argv else (argv, [])
    cmd = own.pop(0) if own and own[0] in ("lib", "scan", "index", "find") else "find"
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    if cmd == "lib":
        ap.add_argument("units", nargs="+", help="sources (compiled with /Ob0), objects, or @FILE: `SRC [FLAGS]` per line")
        ap.add_argument("--out", required=True)
        ap.add_argument("--jobs", type=int, default=2)
        ap.add_argument("--allow-missing", action="store_true", help="exit 0 although units did not compile")
        ap.add_argument("--max-size", type=int, default=300)
        a = ap.parse_args(own)
        jobs = []
        for u in a.units:
            if u.startswith("@"):
                for ln in open(u[1:]):
                    if ln.strip() and not ln.startswith("#"):
                        s, _, fl = ln.strip().partition("\t") if "\t" in ln else ln.strip().partition(" ")
                        jobs.append((s, fl.split() + cl))
            else:
                jobs.append((u, cl))
        import concurrent.futures as cf
        objs, bad = [], []
        tmp = os.path.join(WORK, "obj")
        with cf.ThreadPoolExecutor(max(1, a.jobs)) as ex:
            fut = [(s, ex.submit(compile_unit, s, fl, tmp) if not s.lower().endswith((".obj", ".o")) else None) for s, fl in jobs]
            for s, x in fut:
                o, err = x.result() if x else (s, "")
                objs.append(o) if o else bad.append((s, err))
                if not o:
                    print("inlinefind: %s does not compile, left out: %s" % (s, err), file=sys.stderr)
        if c2build.rust_bin(RUST_BIN):
            os.makedirs(WORK, exist_ok=True)
            lst = os.path.join(WORK, "objects_%d.txt" % os.getpid())
            open(lst, "w").write("".join(os.path.abspath(o) + "\n" for o in objs))
            try:
                rc = rust(["lib", "@" + lst, "--out", a.out, "--max-size", a.max_size] + [x for s, _e in bad for x in ("--missing", s)] +
                          ["--allow-missing"] * a.allow_missing)[0]
            finally:
                os.remove(lst)
            return rc if objs else 1
        lib = make_lib(objs, a.max_size)
        lib.missing = [s for s, _e in bad]
        lib.save(a.out)
        print("%s: %d functions of up to %d bytes from %d of %d units" % (a.out, len(lib.sizes), a.max_size, len(objs), len(jobs)))
        return told(lib.missing, [], a.allow_missing) if objs else 1
    ap.add_argument("--image", required=True)
    ap.add_argument("--functions", required=True)
    if cmd != "index":
        ap.add_argument("--lib", action="append", default=[])
        ap.add_argument("--names", action="append", default=[], help="more names of the image: `VA NAME` lines (the C library's)")
        ap.add_argument("--max-size", type=int, default=300, help="largest candidate, in bytes (300)")
        ap.add_argument("--no-image-helpers", action="store_true")
        ap.add_argument("--min-evidence", type=float, default=14.0, help="bits a first copy must be worth (14)")
        ap.add_argument("--min-ratio", type=float, default=0.95, help="share of the candidate a first copy must have (0.95; "
                        "0.8 lists partial matches too, mostly similar code and no inlined call)")
        ap.add_argument("--only", help="only candidates whose name or address contains this")
        ap.add_argument("--json", action="store_true")
        ap.add_argument("--allow-missing", action="store_true", help="exit 0 although units or drafts were left out")
    if cmd == "find":
        ap.add_argument("--va", required=True)
        ap.add_argument("--size", type=lambda x: int(x, 0))
        ap.add_argument("--draft", help="our object or /FAsc listing of the function")
        ap.add_argument("--func", help="the function in --draft")
    if cmd == "scan":
        ap.add_argument("--vas", help="addresses to search, one per line (default: every function)")
        ap.add_argument("--drafts", help="JSONL {va, obj, func[, ob0, unit]}: the draft of each address")
        ap.add_argument("--df", action="store_true", help="count each candidate's hits over the whole image")
        ap.add_argument("--out", required=True)
    a = ap.parse_args(own)
    if c2build.rust_bin(RUST_BIN):
        return main_rust(cmd, a)
    ix = Index(a.image, a.functions)
    if cmd == "index":
        print("%s: %d functions" % (ix.path, len(ix.at)))
        return 0
    fd = Finder(ix, load_libs(a.lib, a.max_size), a.max_size, not a.no_image_helpers, a.min_evidence, a.min_ratio, names=read_names(a.names))
    if a.only:
        fd.only = {h for h in fd.helpers if any(a.only in x.name or a.only.lower().replace("0x", "") in "%08x" % (x.va or 0)
                                                for x in [h] + h.same)}

    units = [u for lib in fd.libs for u in lib.missing]

    def one(va, size, name, draft=None, df=True, source=None):
        ins = CF.image_insns(ix.img, va, size)
        an = CF.analyse(ins, va & M32, ix.img.arch, ix.img, ix.pop.get)
        c = Caller(an, name, va & M32, size, ins)
        return c, describe(fd, c, fd.find(c.slim, va & M32, name or None, size, None, c), df, draft, source)
    if cmd == "find":
        va = int(a.va, 16)
        row = ix.by_va.get(va & M32)
        if not row and not a.size:
            raise SystemExit("inlinefind: %s is not in --functions: give --size" % a.va)
        draft = load_draft(a.draft, a.func or (row and row[2]) or "", ix.img.arch) if a.draft else None
        c, rows = one(va, a.size or row[1], row[2] if row and row[2] else draft[2] if draft else "", draft)
        if a.json:
            print(json.dumps(dict(va="%08x" % va, name=c.name, size=c.size, blocks=len(c.slim.blocks), limited=fd.limited,
                                  cut_short=fd.cut_short, hits=rows)))
            return told(units, [], True)
        else:
            show_rows(rows, dict(name=c.name, va=c.va, size=c.size, blocks=len(c.slim.blocks), limited=fd.limited, cut_short=fd.cut_short,
                                 searched=fd.considered - fd.generic, generic=fd.generic))
        return told(units, [], True)
    vas = read_vas(a.vas) if a.vas else [r[0] for r in ix.rows]
    drafts = {int(r["va"], 16) & M32: r for r in map(json.loads, open(a.drafts))} if a.drafts else {}
    n, skipped = 0, []
    with open(a.out, "w") as f:
        for va in vas:
            row = ix.by_va.get(va)
            if not row:
                continue
            d, draft, source, why = drafts.get(va), None, None, None
            if a.drafts:
                why = "no draft given" if d is None else d.get("error") or (None if d.get("obj") else "no object")
                try:
                    if not why:
                        draft = load_draft(d["obj"], d["func"], ix.img.arch)
                        source = Source(d["ob0"], draft[2]) if d.get("ob0") else None
                except (Exception, SystemExit) as e:
                    draft, why = None, str(e)
            name = row[2] or (draft[2] if draft else "")   # (named by its draft, it is no candidate for itself)
            _c, rows = one(va, row[1], name, draft, a.df, source)
            if why:
                skipped.append(dict(va="%08x" % va, unit=(d or {}).get("unit", ""), why=why))
            n += len(rows)
            f.write(json.dumps(dict(va="%08x" % va, name=name, size=row[1], blocks=len(_c.slim.blocks), limited=fd.limited, cut_short=fd.cut_short, hits=rows,
                                    **({"not_compared": why} if why else {}))) + "\n")
            f.flush()
        f.write(json.dumps(dict(searched=fd.considered - fd.generic, generic=fd.generic, missing_units=units, not_compared=skipped)) + "\n")
    print("%s: %d hits in %d functions; %d candidates searched, %d too generic" % (a.out, n, len(vas), fd.considered - fd.generic, fd.generic))
    return told(units, skipped, a.allow_missing)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
