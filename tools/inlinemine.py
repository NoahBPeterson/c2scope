#!/usr/bin/env python3
"""inlinemine.py: which pieces of a lifted function were inline functions, learned from the compiler's answer.

usage: inlinemine.py mine RUNDIR --out FILE.jsonl [--vas FILE] [--jobs 8] [--cap 600] [--ins 85] [--corpus NAME]
       inlinemine.py table FILE.jsonl [--least 3]

RUNDIR is an lbench.py run of the lifter (results.jsonl and src/VA.cpp). For each function whose first C++ does not
match, `mine` makes one change at a time: a run of statements, or one load, becomes a __forceinline function that is
called in its place. Every changed text is compiled with the run's flags and compared with the original's bytes. A
change that makes it a MATCH says where an inline function was, which of its operands were parameters and whether it
was a member function. `table` groups those places by their shape (variables, offsets, sizes and callees abstracted) and
counts in how many functions each shape was the whole difference: the shapes worth a rule. No source is needed; with
one, inlinefind.py finds a known function's code at the place.

The forms of one region (statements lst[i:j], inputs, at most one value used after it):
  free      static T f(a, b, ..)
  this      member function of what one input points to
  sub       member function of the subobject at the lowest offset read through that input
  args      as free, the plain statements at its head written as arguments
"""
import argparse, collections, hashlib, json, os, sys, time
import textre as re

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

import branchform
import degoto
from branchform import CALL, core
from degoto import walk_nodes

LOCAL = re.compile(r"(?<![.\w>])(?:t\d+|a\d+|x\d+|self|v_\w+|m?[pr]q?\d+|vq\d+)\b")
SET = re.compile(r"^(\w+) = (.*);$")
INNER = re.compile(r"^((?:unsigned |const )?\w+\*?(?: __restrict)?) (\w+) = (.*);$")
LOAD = re.compile(r"\*\((unsigned char|unsigned short|unsigned int|int|short|char|float|bool|double)\*\)\(\(char\*\)\((t\d+|a\d+|self)\)(?: \+ (\d+))?\)")
SIMPLE = {"int", "unsigned int", "char", "unsigned char", "short", "unsigned short", "bool", "float", "double"}


def types(u):
    """{name: type} of the plain locals and parameters; arrays are left out."""
    out = {}
    for d in u.decls:
        m = re.match(r"^\s+([\w ]+?\*?) (\w+);$", d)
        if m:
            out[m.group(2)] = m.group(1)
    for p in u.sig[u.sig.rindex("(") + 1:-1].split(","):
        m = re.match(r"^\s*([\w ]+?\*?) (\w+)$", p)
        if m:
            out[m.group(2)] = m.group(1)
    return out


def names(lines):
    return [m for l in lines for m in LOCAL.findall(l)]


class Region:
    """lst[i:j] as a function's body: what comes in, what is used after."""

    def __init__(self, u, ty, after, lst, i, j, count):
        self.ok = False
        nodes = lst[i:j]
        if degoto._escapes(nodes) or any(n.kind in ("ret", "case", "goto", "label", "swgoto") or n.kind not in (
                "stmt", "if", "while", "do", "for", "switch", "break", "continue", "blk") for _l, _i, n, _p in walk_nodes(nodes)):
            return
        self.lines = degoto.emit(nodes, 1)
        text = "\n".join(self.lines)
        if "__asm" in text or "v_ret" in text:
            return
        here = collections.Counter(names(self.lines))
        inner = {m.group(2) for l in self.lines for m in [INNER.match(l.strip())] if m}
        defined, ins = set(inner), []
        for n in nodes:
            t = "\n".join(degoto.emit([n], 0))
            m = SET.match(n.text) if n.kind == "stmt" else None
            for v in LOCAL.findall(m.group(2) if m else t):
                if v not in defined and v not in ins:
                    ins.append(v)
            if m:
                defined.add(m.group(1))
        if id(lst[j - 1]) not in after or i and id(lst[i - 1]) not in after:
            return                                           # (code no path reaches: nothing is known of what it leaves)
        if i:                                                # (a temporary of an arm or a loop only: not live on entry)
            live = after[id(lst[i - 1])]
            ins = [v for v in ins if not re.match(r"^[ta]\d+$", v) or v in live or v not in self.sets(text)]
        out = after[id(lst[j - 1])]
        sets = self.sets(text)
        self.outs = [v for v in sorted(sets) if re.match(r"^[ta]\d+$", v) and v in out]
        for v in here:
            private = here[v] == count[v]
            if v in inner and not private:
                return
            if not re.match(r"^(?:[ta]\d+|self)$", v) and v not in inner and not private:
                return
            if re.search(r"&\(?%s\b" % re.escape(v), text) and not private:
                return
            if v not in inner and v not in ty and not private:
                return
            if private and v not in inner and v not in ty:
                return                                       # (an array or a structure: its declaration stays outside)
        if len(self.outs) > 1 or len(ins) > 4:
            return
        self.ins, self.ty, self.text = ins, ty, text
        self.local = [v for v in here if v not in inner and v not in ins]
        self.written = sets
        self.ok = True

    @staticmethod
    def sets(text):
        return set(re.findall(r"(?m)(?:^\s*|\()(\w+) = ", text)) | set(re.findall(r"(?m)^\s*(\w+) [-+|&^*]= ", text))


def norm(text):
    """A region's shape: variables, offsets and callees abstracted in the order they come."""
    ren = {}

    def f(m):
        return ren.setdefault(m.group(0), "v%d" % len(ren))
    t = LOCAL.sub(f, text)
    t = re.sub(r"\bFUN_[0-9a-f]{8}", "FUN", re.sub(r"\bC_[0-9a-f]{8}", "C", t))
    t = re.sub(r"\bil2c_\w+", "C", re.sub(r"\bg_[0-9a-f]{8}", "g", t))
    t = re.sub(r"\)\) \+ \d+|\) \+ \d+\)", lambda m: re.sub(r"\d+", "K", m.group(0)), t)
    t = re.sub(r"->s\d+\(", "->s(", t)
    t = re.sub(r"\(int\)(?=\(|[0-9])", "", t)
    return re.sub(r"\s+", " ", t).strip()


def body(r, ren=lambda t: t, params=(), pre=()):
    decl = ["        %s %s;" % (r.ty[v], v) for v in r.local if v not in params]
    return decl + list(pre) + ["    " + ren(l) for l in r.lines]


def forms(r, lst, i, j):
    """(form, the function's text, what replaces the region) for each way to call it."""
    out = r.outs[0] if r.outs else None
    rt = r.ty[out] if out else "void"
    end = ["        return %s;" % out] if out else []
    call = lambda e: ("%s = (%s)%s;" % (out, rt, e)) if out else e + ";"
    par = lambda vs: ", ".join("%s %s" % (r.ty[v], v) for v in vs)
    N = "ilm_f"
    lead = "        "
    extra = [lead + "%s %s;" % (rt, out)] if out and out not in r.ins and out not in r.local else []
    yield "free", "static __forceinline %s %s(%s)\n{\n%s\n}\n" % (rt, N, par(r.ins), "\n".join(extra + body(r) + end)), \
        call("%s(%s)" % (N, ", ".join(r.ins)))
    # the statements at the head as arguments
    k, sub = 0, {}
    while k < j - i - 1 and lst[i + k].kind == "stmt" and k < 3:
        m = SET.match(lst[i + k].text)
        if not m or CALL.search(m.group(2)) or m.group(1) == out or m.group(1) in r.ins or any(
                re.search(r"\b%s\b" % v, m.group(2)) for v in sub):
            break
        sub[m.group(1)] = m.group(2)
        k += 1
    if sub and all(v in r.ty for v in sub):
        rest = [l for l in r.lines[k:]]
        used = set(names(rest))
        if set(sub) <= used:
            keep = [v for v in r.ins if v in used]
            loc = [v for v in r.local if v not in sub and v in used]
            ps = list(sub) + keep
            yield "args%d" % k, "static __forceinline %s %s(%s)\n{\n%s\n}\n" % (rt, N, par(ps), "\n".join(
                extra + [lead + "%s %s;" % (r.ty[v], v) for v in loc] + ["    " + l for l in rest] + end)), \
                call("%s(%s)" % (N, ", ".join([sub[v] for v in sub] + keep)))
    for b in r.ins:
        if r.ty[b] not in ("int", "char*") or b in r.written:
            continue
        others = [v for v in r.ins if v != b]
        at = re.compile(r"\(char\*\)\((?:\(int\)\(?)?%s\)?\)(?: \+ (\d+))?" % b)
        n = len(re.findall(r"\b%s\b" % b, r.text))
        hits = list(re.finditer(r"\(char\*\)\(%s\)(?: \+ (\d+))?" % b, r.text))
        if not hits:
            continue
        whole = lambda l, k=0: re.sub(r"\b%s\b" % b, "((int)this)" if r.ty[b] == "int" else "((char*)this)", l)
        yield "this", "struct ilm_c {\n    __forceinline %s f(%s) {\n%s\n    }\n};\n" % (rt, par(others), "\n".join(
            extra + body(r, whole) + end)), call("((ilm_c*)(%s))->f(%s)" % (b, ", ".join(others)))
        lo = min(int(h.group(1) or 0) for h in hits)
        if lo and len(hits) == n:
            def move(l):
                def f(m):
                    d = int(m.group(1)) - lo
                    return "(char*)this" + (" + %d" % d if d else "")
                return re.sub(r"\(char\*\)\(%s\) \+ (\d+)" % b, f, l)
            yield "sub", "struct ilm_c {\n    __forceinline %s f(%s) {\n%s\n    }\n};\n" % (rt, par(others), "\n".join(
                extra + body(r, move) + end)), call("((ilm_c*)((int)(%s) + (int)%d))->f(%s)" % (b, lo, ", ".join(others)))


def expanded(text, u, m):
    """The unit with the member function m of a stand-in class written out where it is called, or None."""
    name, ps, code = m.group(1), m.group(2), m.group(3)
    if text.count(name) != 2 and not re.search(r"%s\* mp\d+ = " % name, text):
        return None
    body_ = u.sig + "\n{\n" + "\n".join(u.decls + degoto.emit(u.body)) + u.tail
    c = re.search(r"(?m)^( +)\(\(%s\*\)\((.*)\)\)->f\((.*)\);\n" % name, body_)
    if not c:
        c = re.search(r"(?m)^( +)%s\* (mp\d+) = \(%s\*\)\((.*)\);\n +\2->f\((.*)\);\n" % (name, name), body_)
        if not c:
            return None
        ind, obj, args = c.group(1), c.group(3), c.group(4)
    else:
        ind, obj, args = c.groups()
    names_ = [re.sub(r".*[ &*]", "", p.strip()) for p in ps.split(",") if p.strip()]
    if names_ != [a.strip() for a in args.split(",") if a.strip()]:
        return None                                          # (parameters under other names)
    lines = code.split("\n")
    out = ["    { int ilm_t = (int)(%s);" % obj] + [l[4:] for l in lines if l.strip()] + ["    }"]
    t = "\n".join(ind[4:] + l for l in out).replace("(int)this", "ilm_t").replace("(char*)this", "(char*)(ilm_t)")
    if re.search(r"\bthis\b", t):
        return None
    return u.head.replace(m.group(0), "") + body_[:c.start()] + t + "\n" + body_[c.end():]


def edits(text, longest=9):
    """(key, form, new text) of each single change."""
    try:
        u = branchform.Unit(text)
        after, _defs = branchform.liveness(u)
    except degoto.Fail:
        return
    ty = types(u)
    whole = "\n".join(degoto.emit(u.body))
    count = collections.Counter(LOCAL.findall(whole))
    got = []
    for q, m in enumerate(re.finditer(r"(?ms)^struct (il2c_m\d+_[0-9a-f]{8}) \{\n    __forceinline void f\((.*?)\) \{\n(.*?)^    \}\n\};\n", u.head)):
        t = expanded(text, u, m)
        if t:
            got.append((norm("%s" % m.group(3)), "written out", t))
    # an address formed by an inline function: `p + K` as an argument or a value
    for (b, k), n in collections.Counter(re.findall(r"\(int\)\((t\d+|a\d+) \+ \(int\)(\d+)\)", whole)).items():
        got.append(("address", "this", u.head + "struct ilm_c {\n    __forceinline int f() {\n        return (int)((char*)this + %s);\n    }\n};\n\n" % k +
                    u.sig + "\n{\n" + "\n".join(u.decls) + "\n" + whole.replace("(int)(%s + (int)%s)" % (b, k), "((ilm_c*)(%s))->f()" % b) + u.tail))
    # one load through a getter, and every load of that member
    loads = collections.Counter(LOAD.findall(whole))
    lines = whole.split("\n")

    def unit(fn, lines_):
        return u.head + fn + "\n" + u.sig + "\n{\n" + "\n".join(u.decls + lines_) + u.tail
    for (t, b, k), n in loads.items():
        e = "*(%s*)((char*)(%s)%s)" % (t, b, " + " + k if k else "")
        places = [q for q, l in enumerate(lines) if e in l and not l.strip().startswith(e)]
        fn = "struct ilm_c {\n    __forceinline %s f() {\n        return *(%s*)((char*)this%s);\n    }\n};\n" % (
            t, t, " + " + k if k else "")
        c = "((ilm_c*)(%s))->f()" % b
        if len(places) > 1:
            got.append(("load " + t, "getter-all", unit(fn, [l.replace(e, c) if q in places else l for q, l in enumerate(lines)])))
        for q in places[:6]:
            got.append(("load " + t, "getter", unit(fn, lines[:q] + [lines[q].replace(e, c)] + lines[q + 1:])))
    seen = set()
    lists = []
    for lst, _i, _n, _p in walk_nodes(u.body):
        if id(lst) not in seen:
            seen.add(id(lst))
            lists.append(lst)
    for size in range(1, longest + 1):
        for lst in lists:
            for i in range(0, len(lst) - size + 1):
                if size == 1 and lst[i].kind == "stmt" and re.match(r"^\w+ = \(int\)\(\w+\);$", lst[i].text):
                    continue
                r = Region(u, ty, after, lst, i, i + size, count)
                if not r.ok:
                    continue
                key = norm(r.text)
                for form, fn, new in forms(r, lst, i, i + size):
                    old = lst[i:i + size]
                    lst[i:i + size] = [degoto.N("stmt", text=new)]
                    got.append((key, form, unit(fn, degoto.emit(u.body))))
                    lst[i:i + 1] = old
    return got


# ---- the trials ----

_S = {}


def _init(corpus, rundir, cap):
    import lbench, corpus as corpusmod
    os.environ["CCACHE"] = "0"
    c = corpusmod.Corpus(corpus)
    _S.update(img=c.image(), dir=rundir, cap=cap)


def distance(mine, rels, row):
    """How far our code is from the original's: 4 for each instruction only one side has (registers erased), 1 for each
    that differs in a register, a displacement or a number."""
    import w8_diff, nearmiss, seqmatch, corpus as corpusmod
    va, mask = int(row["va"], 16), nearmiss.mask_fields(corpusmod.unpack(row["mask"]))
    A = _S.get(("A", va))
    if A is None:
        A = list(w8_diff.dis(nearmiss._blank(_S["img"].bytes_at(va, row["size"]), mask), va))
        A = _S["A", va] = ([w8_diff.canon_ins(i) for i in A], [nearmiss._norm(i) for i in A])
    B = list(w8_diff.dis(nearmiss._blank(mine, rels), va))
    B = ([w8_diff.canon_ins(i) for i in B], [nearmiss._norm(i) for i in B])
    d = 0
    for tag, i1, i2, j1, j2 in seqmatch.SequenceMatcher(None, A[0], B[0], autojunk=False).get_opcodes():
        if tag == "equal":
            d += sum(x != y for x, y in zip(A[1][i1:i2], B[1][j1:j2]))
        else:
            d += 4 * max(i2 - i1, j2 - j1)
    return d


_DIST = {}


def trial(vers, text, row):
    """(status, distance) of a text, or None when it does not compile."""
    import clbatch, lbench, w8_diff
    obj, _log = vers.texts.build(text)
    if not obj:
        return None
    try:
        s = lbench.score(obj, row, _S["img"])
        try:
            mine, rels = lbench.obj_function(obj, lbench.thunk_sym(obj))[:2] if lbench.thunk_sym(obj) else \
                w8_diff.ours_bytes(obj, int(row["va"], 16))[:2]
        except RuntimeError:
            return None
        key = (row["va"], bytes(mine), tuple(rels))
        if key not in _DIST:
            if len(_DIST) > 4000:
                _DIST.clear()
            _DIST[key] = distance(bytes(mine).rstrip(b"\xcc"), rels, row)
        return s["status"], 0 if s["status"] == "MATCH" else max(1, _DIST[key])
    finally:
        clbatch.drop(obj)


def _one(a):
    row, x = a
    import lbench
    va = row["va"]
    out = dict(va=va, was=x["status"], base=None, n=0, match=[], got=[], best=None)
    t0 = time.time()
    try:
        text = open(os.path.join(_S["dir"], "src", va + ".cpp")).read().rstrip("\n")
        es = edits(text) or []
        if len(es) > _S["cap"]:                              # (evenly over them: short regions and long ones)
            es = [es[k * len(es) // _S["cap"]] for k in range(_S["cap"])]
        d = os.path.join("/tmp", "ilm%d" % os.getpid())
        os.makedirs(d, exist_ok=True)
        fl = x["flags"]
        w = (row, (os.path.join(d, va + ".cpp"), fl, ""), None, "ilm")
        vers = lbench._Versions(w, _S["img"])
        vers.texts.fetch([text])
        base = trial(vers, text, row)
        out["base"] = base and base[1]
        if base is None:
            raise ValueError("the first C++ does not compile")
        best = (base[1], None, None)
        try:
            for k in range(0, len(es), 60):
                part = es[k:k + 60]
                vers.texts.fetch([t for _k, _f, t in part])
                for key, form, t in part:
                    s = trial(vers, t, row)
                    out["n"] += 1
                    if s is None:
                        out["err"] = out.get("err", 0) + 1
                        continue
                    if s[0] == "MATCH":
                        out["match"].append([key, form, t if len(out["match"]) < 12 else None])
                    out["got"].append([key[:1500], form, s[1] - base[1]])
                    if s[1] < best[0]:
                        best = (s[1], key, form, t)
        finally:
            vers.close()
        out["best"] = best if best[1] else None
    except Exception as ex:
        import traceback
        out["error"] = traceback.format_exc()[-600:]
    out["secs"] = round(time.time() - t0, 1)
    return out


def mine(a):
    import lbench, corpus as corpusmod
    from concurrent.futures import ProcessPoolExecutor, as_completed
    os.environ.setdefault("C2_BUILD", "15.00.30729.1")
    path = lbench.corpus_path(a.corpus)
    rows = {r["va"]: r for r in corpusmod.Corpus(path).rows}
    want = set(open(a.vas).read().split()) if a.vas else None
    todo = []
    for l in open(os.path.join(a.rundir, "results.jsonl")):
        x = json.loads(l)
        if x["status"] in ("DIFF", "UNSUPPORTED", "MATCH")[:3 if a.matched else 2] and (x.get("ins") or 0) >= a.ins and x["c2"] == "15.00" and \
                (want is None or x["va"] in want) and "/Od" not in x["flags"]:
            todo.append((rows[x["va"]], x))
    print("%d functions" % len(todo), flush=True)
    with ProcessPoolExecutor(a.jobs, initializer=_init, initargs=(path, a.rundir, a.cap)) as ex, open(a.out, "w") as f:
        for q, g in enumerate(as_completed([ex.submit(_one, t) for t in todo])):
            f.write(json.dumps(g.result()) + "\n")
            f.flush()


def table(a):
    rows = [json.loads(l) for l in open(a.file)]
    print("%d functions, %d changed texts, %d functions with a match" % (
        len(rows), sum(r["n"] for r in rows), sum(bool(r["match"]) for r in rows)))
    by = {}
    for r in rows:
        one = {}
        for key, form, d in r["got"]:
            k = (key, form) if not a.form else form
            one.setdefault(k, []).append(d)
        won = {(k, f) if not a.form else f for k, f, _t in r["match"]} if r["was"] != "MATCH" else ()
        for k, ds in one.items():
            t = by.setdefault(k, collections.Counter())
            t["n"] += 1
            t["match"] += k in won
            if r["was"] == "MATCH":
                t["kept" if max(ds) == 0 else "lost"] += 1
            else:
                t["better" if min(ds) < 0 else "same" if min(ds) == 0 else "worse"] += 1
                t["sum"] += min(ds)
    print("functions matched | better same worse (distance) | matched ones: kept lost | shape, form")
    for k in sorted(by, key=lambda k: (-by[k]["match"], by[k]["worse"] + by[k]["lost"] - 2 * by[k]["better"]))[:a.top]:
        t = by[k]
        if t["n"] >= a.least:
            print("%4d %3d | %3d %3d %3d %6d | %3d %3d | %s" % (t["n"], t["match"], t["better"], t["same"], t["worse"], t["sum"],
                                                        t["kept"], t["lost"], " :: ".join(k)[:a.width] if not a.form else k))


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    s = p.add_subparsers(dest="cmd", required=True)
    m = s.add_parser("mine")
    m.add_argument("rundir"); m.add_argument("--out", required=True); m.add_argument("--vas"); m.add_argument("--corpus", default="spore")
    m.add_argument("--matched", action="store_true"); m.add_argument("--jobs", type=int, default=8); m.add_argument("--cap", type=int, default=600); m.add_argument("--ins", type=float, default=85)
    t = s.add_parser("table")
    t.add_argument("file"); t.add_argument("--least", type=int, default=2)
    t.add_argument("--form", action="store_true"); t.add_argument("--top", type=int, default=120); t.add_argument("--width", type=int, default=300)
    a = p.parse_args(argv)
    (mine if a.cmd == "mine" else table)(a)


if __name__ == "__main__":
    main()
