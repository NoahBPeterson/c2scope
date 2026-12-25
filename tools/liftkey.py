#!/usr/bin/env python3
"""The lifter's answer key: matched rows (their real source is known), lifted from their bytes alone, and what the
lift's IL does differently from the source's.

usage: liftkey.py sample --n N [--seed S] --out VAS.txt   N matched /O2 rows with C++ source, N/4 per size band
       lbench.py run spore --vas VAS.txt --sample 0 --task lift2il --jobs 2 --out RUNDIR     lift, compile, score
       liftkey.py rate RUNDIR..                           the match rate, per size band and weighted to the population
       liftkey.py il RUNDIR [--jobs 2] [--limit N]        dump both ILs at Lower's entry for the rows that differ
       liftkey.py classify RUNDIR.. [--matched]           the mistake classes, counted (--matched: in the rows that match)
       liftkey.py show RUNDIR VA [--level raw|full]       one function: source IL | lift IL
       liftkey.py read RUNDIR VA.. [--out DIR]            one file per function to read a miss: the source, our C++, both
                                                          ILs, the original's code | ours
       liftkey.py try RUNDIR VA[.NAME].cpp.. [--code]     hand edits of our C++ compiled with the run's flags and scored:
                                                          a cause is proven when undoing it alone gives a MATCH
                  [--corpus NAME] [--ildir DIR]           the corpus (else the run's own, else spore) and the ILs' cache

How a difference gets its name. Both ILs are brought to one canonical form by a list of normalisations (NORMS), each
of which erases one kind of difference (an operand's signedness, a copy kept in a variable, the operands' order, the
blocks' order, ..). When all of them together make the two ILs equal, the ones that cannot be left out are the
function's mistakes, and with only one of them the function has a *sole* mistake. When even all of them leave a
difference, the statements that remain on one side only name it (RESIDUE).
"""
import argparse, collections, hashlib, json, os, random, re, sys
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import seqmatch
os.environ.setdefault("C2_BUILD", "15.00.30729.1")
import corpus as corpusmod
import lbench

CORPUS = os.path.join(ROOT, "work", "corpus", "spore.jsonl")
ILDIR = os.path.join(ROOT, "work", "liftplan", "answerkey", "il")


# ---- the sample ----

def population(corp):
    """The matched /O2 rows with C++ source and a symbol."""
    return [r for r in corp.rows if r["status"] == "matched" and "/O2" in r["flags"].split()
            and r.get("src") and r.get("sym") and not lbench.asm_body(r["src"], r["va"], r["sym"])]


def sample(corp, n, seed):
    """n rows, n / 4 per size band, by a seeded shuffle (a bigger n extends the smaller one's sample)."""
    out = []
    by = collections.defaultdict(list)
    for r in population(corp):
        by[lbench.band(r["size"])].append(r)
    for b in sorted(by):
        rs = sorted(by[b], key=lambda r: r["va"])
        random.Random("liftkey/%s/%d" % (b, seed)).shuffle(rs)
        out += rs[:n // 4]
    return out, {b: len(x) for b, x in by.items()}


POP = {"a<=64": 40129, "b65-256": 15021, "c257-1K": 1371, "d>1K": 144}      # population by band (sample prints it)


def results(dirs):
    out = {}
    for d in dirs:
        ps = [os.path.join(d, "results.jsonl")]
        if not os.path.exists(ps[0]):
            ps = [os.path.join(d, f) for f in os.listdir(d) if re.match(r"part-.*\.jsonl$", f)]
        for p in ps:
            for l in open(p):
                x = json.loads(l)
                x["dir"] = d
                out[x["va"]] = x
    return out


def rate(res):
    by = collections.defaultdict(list)
    for x in res.values():
        by[lbench.band(x["size"])].append(x)
    num = den = 0
    lines = []
    for b in sorted(by):
        c = collections.Counter(x["status"] for x in by[b])
        n, m = len(by[b]), c["MATCH"]
        num += POP[b] * m / n
        den += POP[b]
        lines.append("%-8s n %4d  MATCH %4d (%.1f%%)  %s" % (b, n, m, 100.0 * m / n, dict(c)))
    m = sum(x["status"] == "MATCH" for x in res.values())
    lines.append("all      n %4d  MATCH %4d (%.1f%%); weighted to the population's sizes %.1f%%" % (
        len(res), m, 100.0 * m / max(1, len(res)), 100.0 * num / max(1, den)))
    return lines


# ---- the ILs ----

def il_pair(r, x, corp):
    """(source's IL lines, lift's IL lines), cached under ILDIR by the lift's text."""
    import flagfix, il2c
    src = os.path.join(x["dir"], "src", r["va"] + ".cpp")
    text = open(src).read()
    h = hashlib.md5(text.encode()).hexdigest()[:10]
    rp, lp = os.path.join(ILDIR, r["va"] + ".src.il"), os.path.join(ILDIR, "%s.%s.il" % (r["va"], h))
    cl = r["flags"].split() + r.get("inc", []) + corp.head.get("src_inc", [])
    if not os.path.exists(rp):
        il = il2c.trace_il(r["src"], r["sym"], cl, None)
        open(rp, "w").write("\n".join(il))
    if not os.path.exists(lp):
        fl = flagfix.fix(r["flags"], bytes(corp.image().bytes_at(int(r["va"], 16), r["size"])), int(r["va"], 16), r["c2"])
        il = il2c.trace_il(src, "FUN_" + r["va"], fl.split(), None)
        open(lp, "w").write("\n".join(il))
    return open(rp).read().split("\n"), open(lp).read().split("\n")


def cmd_il(a, corp):
    os.makedirs(ILDIR, exist_ok=True)
    rows = {r["va"]: r for r in corp.rows}
    res = results(a.arg)
    corp.image()
    todo = [x for x in res.values() if x.get("bdiff") is not None and (x["status"] == "MATCH") == a.matched and x["c2"] == "15.00"
            and x["size"] >= 48 * a.matched]
    todo = todo[:a.limit] if a.limit else todo

    def go(x):
        try:
            il_pair(rows[x["va"]], x, corp)
            return None
        except (Exception, SystemExit) as e:
            return x["va"], "%s: %s" % (type(e).__name__, str(e)[:200])
    bad, n = [], 0
    with ThreadPoolExecutor(a.jobs) as ex:
        for e in ex.map(go, todo):
            n += 1
            if e:
                bad.append(e)
            if n % 10 == 0:
                print(n, "of", len(todo), "failed", len(bad), flush=True)
    print("done", len(todo), "failed", bad)


# ---- an IL as statements in blocks ----
#
# operand: ('n', value, ty) number | ('f', text, ty) float constant | ('v', name, ty) variable | ('g', ty) a global's
# value | ('G',) an address the linker fills in (global, string, vtable, function) | ('&', name) a local's address |
# ('m', ((operand, scale), ..), disp, ty) memory | ('a', ((operand, scale), ..), disp) an address formed |
# ('x', op, (operand, ..), ty) an expression folded in

class Stmt:
    __slots__ = ("op", "dst", "src", "cc", "lab", "ty", "deflt", "cases", "orig")

    def __init__(self, op, dst=(), src=(), cc=None, lab=None, ty=None):
        self.op, self.dst, self.src, self.cc, self.lab, self.ty = op, list(dst), list(src), cc, lab, ty
        self.deflt, self.cases, self.orig = None, [], None

    def copy(self):
        s = Stmt(self.op, self.dst, self.src, self.cc, self.lab, self.ty)
        s.deflt, s.cases, s.orig = self.deflt, list(self.cases), self.orig
        return s


class Block:
    def __init__(self):
        self.st, self.succ = [], []

    def copy(self):
        b = Block()
        b.st, b.succ = [s.copy() for s in self.st], list(self.succ)
        return b


SIZE = {"1": 1, "2": 2, "4": 4, "8": 8}


class Sym(tuple):
    """A global or an address operand that remembers its spelling (name, note, offset), for writing the line back;
    it compares as the plain tuple, so nothing that compares ILs sees it."""
    def __new__(cls, t, name, note=None, disp=0):
        o = tuple.__new__(cls, t)
        o.info = (name, note, disp)
        return o


def operand(t, note):
    if t.startswith("["):
        m = re.match(r"^\[(.*)\](?:@[0-9a-f]+)?:([0-9a-f]+)$", t)
        if not m:
            return ("v", t, "?")
        inner, ty = m.groups()
        terms, disp, glob = [], 0, False
        # terms are NAME:ty or NAME:ty*S or numbers; a decorated name may hold anything but '+' and '-'
        for term in re.findall(r"-?\d+(?=\+|-|$)|[^+]+", inner):
            term = term.strip().lstrip("+")
            m2 = re.match(r"^(.+):([0-9a-f]+)(?:\*(\d+))?$", term)
            if re.match(r"^-?\d+$", term):
                disp += int(term)
            elif m2:
                nm, nt, sc = m2.groups()
                # a displacement glued to the last term: `_x:1004-8`
                terms.append((operand(nm + ":" + nt, None), int(sc or 1)))
            else:
                m3 = re.match(r"^(.+:[0-9a-f]+(?:\*\d+)?)(-\d+)$", term)
                if m3:
                    disp += int(m3.group(2))
                    m4 = re.match(r"^(.+):([0-9a-f]+)(?:\*(\d+))?$", m3.group(1))
                    terms.append((operand(m4.group(1) + ":" + m4.group(2), None), int(m4.group(3) or 1)))
                else:
                    terms.append((("v", term, "?"), 1))
        terms = [(Sym(("G",), getattr(x, "info", (None,))[0], None, disp) if x[0] == "g" else x, s) for x, s in terms]
        if any(x[0] == "G" for x, _s in terms):
            disp = 0                                   # base + offset of a global is one address, named differently
        if note == "&":
            return ("a", tuple(terms), disp)
        return ("m", tuple(terms), disp, ty)
    m = re.match(r"^(?:\w+=)?(.+):([0-9a-f]+)$", t)
    if not m:
        return ("v", t, "?")
    n, ty = m.groups()
    if n == "fconst":
        v = re.match(r"-?[\d.]+(?:e[-+]?\d+)?", note or "")
        return ("f", float(v.group(0)) if v else note, ty)
    if re.match(r"^-?\d+$", n):
        v = int(n)
        return ("n", v - (1 << 32) if v >= 1 << 31 else v, ty)
    isg = n.startswith(("?", "@", "$", "__real")) or re.match(r"_(g|sub|FUN)_[0-9a-f]{6,8}$", n) or not re.match(r"^(_\w+|t\d+|s\d+|k\d+)$", n)
    if note == "&":
        return Sym(("G",), n, note) if isg else ("&", n)
    if note and note not in ("&",) and not re.match(r"^-?[\d.]+", note) and not note.startswith("L"):
        return Sym(("G",), n, note)
    if isg:
        return Sym(("g", ty), n)
    return ("v", n, ty)


class Func:
    """One IL as basic blocks of statements, plus counts of what is not an instruction."""

    def __init__(self, lines, views=True):
        import il2c
        self.marks = collections.Counter()
        seq = []                                        # ('L', addr) | Stmt
        lastsw = None
        for l in lines:
            if l.startswith("L "):
                seq.append(("L", l.split()[1]))
            elif l.startswith("P "):
                f = l.split()
                self.marks[f[2]] += 1
            elif l.startswith("A "):
                self.marks["unwind"] += l.startswith("A I")
            elif l.startswith("C ") and lastsw is not None:
                f = l.split()
                lastsw.cases.append((f[2], f[3], f[4][1:]))
            elif l.startswith("I "):
                p = il2c.parse_line(l)
                op, notes = p["op"], p["notes"]
                dst = [t for t in p["dsts"] if not re.match(r"^pas\d+", t)]
                src = [(i, t) for i, t in enumerate(p["srcs"]) if not re.match(r"^pas\d+", t)]
                D = [operand(t, notes.get("d%d" % i)) for i, t in enumerate(dst)]
                S = [operand(t, notes.get("s%d" % i)) for i, t in src]
                ty = re.search(r":([0-9a-f]+)$", (dst or [src[0][1] if src else ":0"])[0])
                ty = ty.group(1) if ty else "?"
                if op in ("OPBRANCH", "OPGOTO"):
                    lab = notes.get("s0", "")
                    seq.append(Stmt("br" if op == "OPBRANCH" else "goto", [], S[1:], notes.get("cc"), lab.lstrip("L")))
                elif op == "OPSWITCH":
                    s = Stmt("switch", [], S[:1])
                    s.deflt = notes.get("default", "L")[1:]
                    lastsw = s
                    seq.append(s)
                else:
                    o = {"OPASSIGN": "=", "mov": "=", "lea": "=", "OPLEA": "=", "OPCONVERT": "cvt", "OPVOLATILEASSIGN": "=v"}.get(op, op)
                    self.marks["volatile"] += op == "OPVOLATILEASSIGN"
                    if o in ("OPARG",):
                        o = "arg"
                    if o == "OPCALL":
                        tgt = S[0] if S else ("G",)
                        nargs = len(S) - 1
                        if tgt[0] == "g":
                            tgt = ("G",)
                        # the target's address registers repeated at the end
                        seq.append(Stmt("call", D, [tgt], ty=ty))
                    else:
                        seq.append(Stmt(o, D, S, notes.get("cc") if op in ("OPQUESTION", "OPSETCC", "OPSELECT") else None, ty=ty))
                    if notes.get("intrin"):
                        seq[-1].op = "intrin%s" % notes["intrin"]
                if isinstance(seq[-1], Stmt) and seq[-1].orig is None:
                    q = seq[-1]                    # the line, and what it said, to write it back unchanged
                    q.orig = (l, p, q.op, list(q.dst), list(q.src), q.cc)
        if views:
            self.fix_views(seq)
        self.blocks, self.entry = self.cfg(seq)

    @staticmethod
    def fix_views(seq):
        """A temporary read but never written is a byte view of the value just computed (`t248:2004 <- x`, then
        `t236:2001 & 1`): it gets that value's name."""
        defd = {d[1] for s in seq if isinstance(s, Stmt) for d in s.dst if d[0] == "v"}
        used = collections.Counter(u[1] for s in seq if isinstance(s, Stmt) for u in all_vars(s))
        last = []
        for s in seq:
            if not isinstance(s, Stmt):
                continue
            ren = {}
            for u in all_vars(s):
                if re.match(r"t\d+$", u[1]) and u[1] not in defd and last:
                    ren[u[1]] = last[-1]
            if ren:
                subst(s, lambda o: ("v", ren[o[1]], o[2]) if o[0] == "v" and o[1] in ren else o)
            for d in s.dst:
                if d[0] == "v" and not used[d[1]]:
                    last = (last + [d[1]])[-4:]

    @staticmethod
    def cfg(seq):
        blocks, lab2, cur = [], {}, Block()
        blocks.append(cur)
        for s in seq:
            if isinstance(s, tuple):
                if cur.st:
                    cur = Block()
                    blocks.append(cur)
                lab2[s[1]] = cur
                cur.labs = getattr(cur, "labs", []) + [s[1]]
            else:
                cur.st.append(s)
                if s.op in ("br", "goto", "switch") or s.op in ("OPRET",):
                    cur = Block()
                    blocks.append(cur)
        end = Block()
        blocks.append(end)
        for i, b in enumerate(blocks[:-1]):
            nx = blocks[i + 1]
            t = b.st[-1] if b.st else None
            if t is None or t.op not in ("br", "goto", "switch"):
                b.succ = [nx] if not (t and t.op == "OPRET") else [end]
            elif t.op == "goto":
                b.succ = [lab2.get(t.lab, end)]
                b.st.pop()
            elif t.op == "br":
                b.succ = [lab2.get(t.lab, end), nx]       # taken, fall
            else:
                b.succ = [lab2.get(x, end) for _l, _h, x in t.cases] + [lab2.get(t.deflt, end)]
        # empty blocks threaded, straight runs joined
        def thread(b, seen=()):
            while not b.st and len(b.succ) == 1 and b is not end and b not in seen:
                seen = seen + (b,)
                b = b.succ[0]
            return b
        entry = thread(blocks[0])
        for b in blocks:
            b.succ = [thread(s) for s in b.succ]
        while True:
            live, todo = [], [entry]
            while todo:
                b = todo.pop()
                if b in live:
                    continue
                live.append(b)
                todo += b.succ
            preds = collections.Counter(id(s) for b in live for s in b.succ)
            for b in live:
                if len(b.succ) == 1 and preds[id(b.succ[0])] == 1 and b.succ[0] is not end and b.succ[0] is not entry \
                        and b.succ[0] is not b and not (b.st and b.st[-1].op == "switch"):
                    n = b.succ[0]
                    b.st, b.succ = b.st + n.st, n.succ
                    break
            else:
                break
        order = [b for b in blocks if b in live]
        return order, entry

    def copy(self):
        f = Func.__new__(Func)
        f.marks = self.marks
        m = {id(b): b.copy() for b in self.blocks}
        f.blocks = [m[id(b)] for b in self.blocks]
        for b in f.blocks:
            b.succ = [m[id(s)] for s in b.succ]
        f.entry = m[id(self.entry)]
        return f

    def stmts(self):
        return [s for b in self.blocks for s in b.st]


def walk(o):
    yield o
    if o[0] in ("m", "a"):
        for x, _s in o[1]:
            yield from walk(x)
    elif o[0] == "x":
        for x in o[2]:
            yield from walk(x)


def all_vars(s):
    """The variables a statement reads (memory destinations' addresses included)."""
    for o in s.src:
        for x in walk(o):
            if x[0] == "v":
                yield x
    for o in s.dst:
        if o[0] != "v":
            for x in walk(o):
                if x[0] == "v":
                    yield x


def mapop(o, f):
    if o[0] in ("m", "a"):
        o = (o[0], tuple((mapop(x, f), s) for x, s in o[1])) + o[2:]
    elif o[0] == "x":
        o = ("x", o[1], tuple(mapop(x, f) for x in o[2]), o[3])
    return f(o)


def subst(s, f, dst=True):
    """f over every operand a statement reads (and, with dst, its variable destinations)."""
    s.src = [mapop(o, f) for o in s.src]
    s.dst = [mapop(o, f) if (dst or o[0] != "v") else o for o in s.dst]


# ---- the normalisations ----

CCNEG = {"e": "ne", "ne": "e", "l": "ge", "ge": "l", "g": "le", "le": "g", "b": "ae", "ae": "b", "a": "be", "be": "a",
         "s": "ns", "ns": "s", "p": "np", "np": "p", "o": "no", "no": "o"}
CCSWAP = {"e": "e", "ne": "ne", "l": "g", "g": "l", "ge": "le", "le": "ge", "b": "a", "a": "b", "ae": "be", "be": "ae"}
COMM = {"OPADD", "OPMUL", "OPAND", "OPOR", "OPXOR", "OPIVADD", "OPIVMUL"}


def counts(f):
    nd, nu = collections.Counter(), collections.Counter()
    for s in f.stmts():
        for d in s.dst:
            if d[0] == "v":
                nd[d[1]] += 1
        for u in all_vars(s):
            nu[u[1]] += 1
        for o in s.src + s.dst:
            for x in walk(o):
                if x[0] == "&":
                    nd[x[1]] += 100                     # address taken: not a plain value
    return nd, nu


def replace_all(f, env):
    """Every read of a variable in env becomes env's operand (chains followed)."""
    def full(o, k=0):
        if o[0] == "v" and o[1] in env and k < 20:
            return full(env[o[1]], k + 1)
        if o[0] in ("m", "a", "x"):
            return mapop(o, lambda x: full(x, k + 1) if x[0] == "v" else x)
        return o
    for s in f.stmts():
        if any(u[1] in env for u in all_vars(s)):
            s.src = [full(o) if o[0] == "v" else mapop(o, lambda x: full(x) if x[0] == "v" else x) for o in s.src]
            s.dst = [o if o[0] == "v" else mapop(o, lambda x: full(x) if x[0] == "v" else x) for o in s.dst]


def n_copies(f):
    """A value's copies: `v = w` (w never written again, or a call's / operation's result used nowhere else)."""
    for _k in range(8):
        nd, nu = counts(f)
        env, gone = {}, set()
        for s in f.stmts():
            if s.op == "=" and len(s.src) == 1 and s.dst and s.dst[0][0] == "v":
                d, w = s.dst[0], s.src[0]
                if w[0] == "v" and w[1] == d[1]:
                    gone.add(id(s))
                elif nd[d[1]] == 1 and (w[0] == "v" and nd[w[1]] <= 1 or w[0] in ("n", "G", "f")):
                    env[d[1]] = w
                    gone.add(id(s))
        if gone:
            replace_all(f, env)
            for b in f.blocks:
                b.st = [s for s in b.st if id(s) not in gone]
            continue
        n = 0
        for b in f.blocks:
            i = 0
            while i < len(b.st):
                s = b.st[i]
                i += 1
                if s.op != "=" or len(s.src) != 1 or not s.dst or s.dst[0][0] != "v":
                    continue
                d, w = s.dst[0], s.src[0]
                if not (w[0] == "v" and nd[w[1]] == 1 and nu[w[1]] == 1):
                    continue
                for j in range(i - 2, -1, -1):          # w = op ..; v = w, w used only here: v = op ..
                    q = b.st[j]
                    if any(x[:2] == ("v", w[1]) for x in q.dst):
                        q.dst = [("v", d[1], x[2]) if x[:2] == ("v", w[1]) else x for x in q.dst]
                        b.st.pop(i - 1)
                        i -= 1
                        n += 1
                        break
                    if any(u[1] == d[1] for u in all_vars(q)) or any(x[:2] == ("v", d[1]) for x in q.dst):
                        break
        if not n:
            return


def n_webs(f):
    """One variable holding several unrelated values (its separate definition-use webs) as several variables."""
    nd, _nu = counts(f)
    multi = {v for v, n in nd.items() if 1 < n < 100}
    if not multi:
        return
    # reaching definitions: (variable, definition id); 0 = on entry
    reach = {id(b): set() for b in f.blocks}
    reach[id(f.entry)] = {(v, 0) for v in multi}
    defs = {}
    for b in f.blocks:
        for s in b.st:
            for d in s.dst:
                if d[0] == "v" and d[1] in multi:
                    defs[id(s)] = d[1]

    def flow(b, vis=None):
        cur = set(reach[id(b)])
        for s in b.st:
            if vis:
                vis(s, cur)
            if id(s) in defs:
                v = defs[id(s)]
                cur = {x for x in cur if x[0] != v} | {(v, id(s))}
        return cur
    work = list(f.blocks)
    while work:
        b = work.pop()
        o = flow(b)
        for n in b.succ:
            if id(n) in reach and not o <= reach[id(n)]:
                reach[id(n)] |= o
                work.append(n)
    par = {}

    def find(x):
        while par.get(x, x) != x:
            x = par[x]
        return x
    use = {}

    def vis(s, cur):
        rmw = {d[1] for d in s.dst if d[0] == "v"} & {u[1] for u in all_vars(s)}
        for v in {u[1] for u in all_vars(s)} & multi:
            ds = [x for x in cur if x[0] == v]
            for x in ds[1:]:
                par[find(x)] = find(ds[0])
            if ds:
                use[(id(s), v)] = ds[0]
                if v in rmw and id(s) in defs:            # `v += 1` keeps its variable
                    par[find((v, id(s)))] = find(ds[0])
    for b in f.blocks:
        flow(b, vis)
    names = {}

    def nm(x):
        r = find(x)
        return names.setdefault(r, "%s.%d" % (r[0], len(names)))
    for b in f.blocks:
        for s in b.st:
            i = id(s)
            s.src = [mapop(o, lambda o: ("v", nm(use[(i, o[1])]), o[2]) if o[0] == "v" and (i, o[1]) in use else o) for o in s.src]
            s.dst = [(("v", nm((o[1], i)), o[2]) if i in defs and defs[i] == o[1] else o) if o[0] == "v" else
                     mapop(o, lambda o: ("v", nm(use[(i, o[1])]), o[2]) if o[0] == "v" and (i, o[1]) in use else o) for o in s.dst]


def n_addr(f):
    """Addresses formed ahead (`lea t <- [x+N]`, a member's address kept) folded into the memory they name."""
    for _k in range(6):
        nd, _nu = counts(f)
        defs = collections.defaultdict(list)
        for s in f.stmts():
            for d in s.dst:
                if d[0] == "v":
                    defs[d[1]].append(s)
        env, gone = {}, set()
        for v, ds in defs.items():
            s = ds[0]
            a = None
            if len(s.dst) != 1 or nd[v] >= 100:
                continue
            if s.op == "=" and len(s.src) == 1 and s.src[0][0] == "a":
                a = s.src[0]
            elif s.op in ("OPADD", "OPIVADD", "add") and len(s.src) == 2 and s.src[1][0] == "n" and s.src[0][0] == "v":
                a = ("a", ((s.src[0], 1),), s.src[1][1])
            # every definition is this same address (the same lea repeated in two arms) and its parts do not change
            if a is None or not all((q.op, q.src) == (s.op, s.src) for q in ds) or \
                    any(x[0] == "v" and nd[x[1]] > 1 for o, _s in a[1] for x in walk(o)):
                continue
            if any(x[0] == "v" and x[1] == v for x in walk(a)):
                continue
            env[v] = a
            gone |= {id(q) for q in ds}
        if not env:
            break

        def put(o):
            if o[0] in ("m", "a"):
                ts, disp = [], o[2]
                for x, sc in o[1]:
                    if x[0] == "v" and x[1] in env and sc == 1:
                        a = env[x[1]]
                        ts += list(a[1])
                        disp += a[2]
                    elif x[0] == "v" and x[1] in env:
                        ts.append((env[x[1]], sc))
                    else:
                        ts.append((x, sc))
                return (o[0], tuple(ts), disp) + o[3:]
            return o

        for _j in range(4):
            for s in f.stmts():
                s.src = [env[o[1]] if o[0] == "v" and o[1] in env else mapop(o, put) for o in s.src]
                s.dst = [o if o[0] == "v" else mapop(o, put) for o in s.dst]
        for b in f.blocks:
            b.st = [s for s in b.st if id(s) not in gone]
    # an address with no displacement is the value itself
    for s in f.stmts():
        s.src = [o[1][0][0] if o[0] == "a" and len(o[1]) == 1 and o[2] == 0 and o[1][0][1] == 1 else o for o in s.src]


def ret_next(b, i, d):
    t = b.st[-1]
    return i < len(b.st) - 1 and t.op == "OPRET" and len(t.src) == 1 and t.src[0][:2] == ("v", d[1]) and \
        not any(x[:2] == ("v", d[1]) for k in range(i + 1, len(b.st) - 1) for x in list(all_vars(b.st[k])) + b.st[k].dst)


def n_cse(f):
    """A load (or an expression) kept in a variable and used several times, computed again at each use instead."""
    for _k in range(2):
        nd, nu = counts(f)
        env, gone = {}, set()
        for s in f.stmts():
            if len(s.dst) != 1 or s.dst[0][0] != "v" or s.op in ("call", "arg", "OPNEWSTATE") or s.op.startswith("intrin"):
                continue
            v = s.dst[0][1]
            if nd[v] != 1 or nu[v] < 2:
                continue
            e = s.src[0] if s.op == "=" and len(s.src) == 1 else ("x", s.op, tuple(s.src), s.ty)
            if len(key(e)) > 60 or e[0] == "v" or any(x[0] == "v" and (x[1] == v or x[1] in env) for x in walk(e)):
                continue
            env[v] = e
            gone.add(id(s))
        if not env:
            break
        replace_all(f, env)
        for b in f.blocks:
            b.st = [s for s in b.st if id(s) not in gone]
    n_fold(f)


def n_ret(f):
    """What the function returns."""
    for b in f.blocks:
        b.st = [s for s in b.st if s.op != "OPRET"]
    for _k in range(10):                                # what only the return read
        _nd, nu = counts(f)
        n = 0
        for b in f.blocks:
            k = [s for s in b.st if not (len(s.dst) == 1 and s.dst[0][0] == "v" and not nu[s.dst[0][1]] and
                                         s.op in ("=", "OPADD", "OPSUB", "OPOR", "OPAND", "cvt", "OPPAREN", "OPSHR", "OPQUESTION", "OPCMP"))]
            n += len(b.st) - len(k)
            b.st = k
        if not n:
            break
    for s in f.stmts():
        if s.op == "call":
            s.dst = [d for d in s.dst if d[0] != "v" or nu[d[1]]]


def n_intrin(f):
    """Intrinsics (memcpy, memset, ..) as the calls they are."""
    for s in f.stmts():
        if s.op.startswith("intrin"):
            s.op, s.src = "call", [("G",)]
        elif s.op in ("OPMBARG",):
            s.op = "arg"


def n_fold(f):
    """Values used once folded into their use (a load kept in a variable, or read where it is used)."""
    nd, nu = counts(f)
    for b in f.blocks:
        i = 0
        while i < len(b.st):
            s = b.st[i]
            i += 1
            if len(s.dst) != 1 or s.dst[0][0] != "v" or s.op in ("call", "arg", "OPNEWSTATE") or s.op.startswith("intrin"):
                continue
            d = s.dst[0]
            if any(x[:2] == ("v", d[1]) for o in s.src for x in walk(o)):
                continue
            e = s.src[0] if s.op == "=" and len(s.src) == 1 else ("x", s.op, tuple(s.src), s.ty)
            if ret_next(b, i - 1, d):                    # `v = e; return v`, v of several paths
                b.st[-1].src = [e]
                b.st.pop(i - 1)
                i -= 1
                continue
            if nd[d[1]] != 1 or nu[d[1]] != 1:
                continue
            for j in range(i, len(b.st)):
                if any(u[1] == d[1] for u in all_vars(b.st[j])):
                    subst(b.st[j], lambda o: e if o[0] == "v" and o[1] == d[1] else o, dst=False)
                    b.st.pop(i - 1)
                    i -= 1
                    break


def n_sign(f):
    """Signed / unsigned (and pointer) types as one."""
    def g(o):
        if o[0] in ("v", "n", "g", "m", "x") and isinstance(o[-1], str) and o[-1].startswith("2"):
            return o[:-1] + ("1" + o[-1][1:],)
        return o
    for s in f.stmts():
        subst(s, g)
        if s.ty and s.ty.startswith("2"):
            s.ty = "1" + s.ty[1:]


def n_type(f):
    """Types erased (a byte kept as an int, bool as char, float as double); conversions between them dropped."""
    def g(o):
        if o[0] in ("v", "n", "g", "m", "x"):
            o = o[:-1] + ("",)
        if o[0] == "x" and o[1] == "cvt" and len(o[2]) == 1:
            return o[2][0]
        return o
    for s in f.stmts():
        subst(s, g)
        s.ty = ""
        if s.op == "cvt":
            s.op = "="


def n_cmp(f):
    """A compare's condition: signed and unsigned conditions as one."""
    M = {"b": "l", "ae": "ge", "a": "g", "be": "le"}
    for s in f.stmts():
        s.cc = M.get(s.cc, s.cc)


def key(o):
    """An operand's text with no variable names."""
    k = o[0]
    if k == "n":
        return "%d" % o[1]
    if k == "f":
        return "%sf" % o[1]
    if k in ("v", "&"):
        return "V" if k == "v" else "&V"
    if k in ("g", "G"):
        return k
    if k in ("m", "a"):
        return ("[%s+%d]" if k == "m" else "&[%s+%d]") % ("+".join(sorted("%s*%d" % (key(x), s) for x, s in o[1])), o[2])
    return "%s(%s)" % (o[1], ",".join(key(x) for x in o[2]))


def cmpkey(o):
    return (o[0] == "n", key(o))


def skey(s):
    return "%s %s <- %s %s" % (s.op, ",".join(key(d) for d in s.dst), ",".join(key(x) for x in s.src), s.cc or "")


def n_commute(f):
    """The two operands of a commutative operator (or of a compare, its condition turned) in one order."""
    def g(o):
        if o[0] in ("m", "a"):
            return (o[0], tuple(sorted(o[1], key=lambda x: (key(x[0]), x[1])))) + o[2:]
        if o[0] == "x" and o[1] in COMM:
            return ("x", o[1], tuple(sorted(o[2], key=key)), o[3])
        return o
    for b in f.blocks:
        for i, s in enumerate(b.st):
            subst(s, g)
            if s.op in COMM and len(s.src) == 2:
                s.src.sort(key=key)
            if s.op in ("br", "OPQUESTION") and s.cc and s.src and s.src[0][0] == "x" and s.src[0][1] == "OPCMP" and len(s.src[0][2]) == 2:
                x = s.src[0]
                if cmpkey(x[2][0]) > cmpkey(x[2][1]):
                    s.src[0] = ("x", "OPCMP", (x[2][1], x[2][0]), x[3])
                    s.cc = CCSWAP.get(s.cc, s.cc)
            if s.op == "OPCMP" and len(s.src) == 2 and cmpkey(s.src[0]) > cmpkey(s.src[1]):
                s.src.reverse()
                for t in b.st[i + 1:]:
                    if t.cc:
                        t.cc = CCSWAP.get(t.cc, t.cc)


def n_flow(f):
    """The blocks in one order (depth first, each branch with its condition in one polarity)."""
    for b in f.blocks:
        t = b.st[-1] if b.st else None
        if t is not None and t.op == "br" and t.cc in ("ne", "ge", "le", "ae", "be", "ns", "np") and len(b.succ) == 2:
            t.cc = CCNEG[t.cc]
            b.succ.reverse()
    order, seen = [], set()

    def go(b):
        stack = [b]
        while stack:
            x = stack.pop()
            if id(x) in seen:
                continue
            seen.add(id(x))
            order.append(x)
            stack += reversed(x.succ)
    go(f.entry)
    f.blocks = order


def n_tails(f):
    """Blocks that only end the function, copied into each block that reaches them (one return, or one per path)."""
    end = f.blocks[-1] if not f.blocks[-1].st else None
    for _k in range(20):
        done = False
        preds = collections.defaultdict(list)
        for b in f.blocks:
            for s in b.succ:
                preds[id(s)].append(b)
        for t in list(f.blocks):
            if t is f.entry or len(t.st) > 3 or not t.st or any(s.st for s in t.succ) or len(preds[id(t)]) < 2:
                continue
            if any(t is s for s in t.succ):
                continue
            for p in preds[id(t)]:
                if len(p.succ) == 1:
                    p.st += [s.copy() for s in t.st]
                    p.succ = list(t.succ)
                else:
                    c = t.copy()
                    c.succ = list(t.succ)
                    p.succ = [c if s is t else s for s in p.succ]
                    f.blocks.append(c)
            f.blocks.remove(t)
            done = True
            break
        if not done:
            break
    _ = end


def n_order(f):
    """Statements inside a block in one order."""
    for b in f.blocks:
        tail = b.st[-1:] if b.st and b.st[-1].op in ("br", "switch") else []
        body = b.st[:len(b.st) - len(tail)]
        cmpi = [s for s in body if tail and s.op == "OPCMP" and s is body[-1]]
        rest = [s for s in body if s not in cmpi]
        b.st = sorted(rest, key=skey) + cmpi + tail


def n_frame(f):
    """Locals in memory (arrays, structures, address-taken) as one area."""
    def g(o):
        if o[0] == "&":
            return ("&", "LOC")
        if o[0] == "m" and any(x[0] == "&" for x, _s in o[1]):
            return ("v", "LOC", o[3])
        if o[0] == "a" and any(x[0] == "&" for x, _s in o[1]):
            return ("&", "LOC")
        return o
    nd, _ = counts(f)
    for s in f.stmts():
        subst(s, g)
        subst(s, lambda o: ("v", "LOC", o[2]) if o[0] == "v" and nd[o[1]] >= 100 else o)


def n_names(f):
    """Which variable holds which value: erased."""
    for s in f.stmts():
        subst(s, lambda o: ("v", "V", o[2]) if o[0] == "v" else ("&", "V") if o[0] == "&" else o)


# applied in this order; a class is needed when leaving it out makes the two ILs differ
NORMS = [("ret", n_ret, "what the function returns (a value from a void function)"),
         ("webs", n_webs, "one variable reused for unrelated values, or several"),
         ("copies", n_copies, "a copy kept in a variable"),
         ("addr", n_addr, "a member's address formed ahead"),
         ("intrin", n_intrin, "an intrinsic (memcpy, memset, memcmp) as a call, or the reverse"),
         ("tails", n_tails, "returns merged or repeated"),
         ("fold", n_fold, "a value kept in a temporary or read where it is used"),
         ("cse", n_cse, "a load or expression kept for several uses, or computed again at each"),
         ("sign", n_sign, "signed / unsigned type"),
         ("type", n_type, "a width or type (byte as int, bool, short, float / double)"),
         ("cmp", n_cmp, "signed / unsigned compare"),
         ("commute", n_commute, "operand order"),
         ("frame", n_frame, "locals in memory laid out otherwise"),
         ("flow", n_flow, "block order / branch polarity"),
         ("order", n_order, "statement order in a block"),
         ("names", n_names, "one variable or two")]
NDOC = {k: d for k, _f, d in NORMS}


def render(f, typed=True):
    """The function's text: variables and labels renamed in order of appearance."""
    names, bn = {}, {}
    for i, b in enumerate(f.blocks):
        bn[id(b)] = i

    def o2(o):
        k = o[0]
        ty = ":" + o[-1] if k in ("n", "f", "v", "g", "m", "x") and o[-1] else ""
        if k in ("n", "f"):
            return "%s%s" % (o[1], ty)
        if k == "v":
            return names.setdefault(o[1], o[1] if o[1] in ("V", "LOC") else "v%d" % len(names)) + ty
        if k == "&":
            return "&" + names.setdefault(o[1], o[1] if o[1] in ("V", "LOC") else "v%d" % len(names))
        if k == "g":
            return "glob" + ty
        if k == "G":
            return "ADDR"
        if k in ("m", "a"):
            t = "+".join(o2(x).split(":")[0] + ("*%d" % s if s != 1 else "") for x, s in o[1])
            t = "%s%+d" % (t, o[2]) if o[2] else t
            return ("[%s]" if k == "m" else "&[%s]") % t + ty
        return "%s(%s)%s" % (o[1].replace("OP", ""), ", ".join(o2(x) for x in o[2]), ty)
    out = []
    for i, b in enumerate(f.blocks):
        out.append("B")
        for s in b.st:
            src = ", ".join(o2(x) for x in s.src)
            dst = ", ".join(o2(x) for x in s.dst)
            out.append("  " + (dst + " <- " if dst else "") + s.op.replace("OP", "") + " " + src + (" " + s.cc if s.cc else ""))
        out.append("  -> " + " ".join("+%d" % (bn[id(s)] - i) if id(s) in bn else "end" for s in b.succ))
    return out


def norm(f, skip=()):
    f = f.copy()
    for k, fn, _d in NORMS:
        if k not in skip:
            fn(f)
    return f


SKIPORDER = ["names", "order", "type", "cse", "frame", "flow", "tails", "fold", "ret", "intrin", "commute", "sign", "cmp",
             "addr", "copies", "webs"]


def bag(f):
    """The statements as a multiset, variables unnamed."""
    c = collections.Counter(skey(s) for s in f.stmts())
    c["blocks"] = len([b for b in f.blocks if b.st])
    return c


def dist(a, b):
    x, y = bag(a), bag(b)
    return sum(((x - y) + (y - x)).values())


def needed(a, b):
    """(the classes that make a and b equal, or None when all of them do not)."""
    if render(a) == render(b):
        return []
    if render(norm(a)) != render(norm(b)):
        return None
    skip = []
    # leave out what can be left out, the strongest normalisations first
    for k in SKIPORDER:
        s = skip + [k]
        if render(norm(a, s)) == render(norm(b, s)):
            skip = s
    return [k for k, _f, _d in NORMS if k not in skip]


# ---- the classes ----

def opname(k):
    return k.split(" ")[0]


def residue(a, b):
    """What is left on one side only after every normalisation, named."""
    x, y = bag(a), bag(b)
    s, l = x - y, y - x
    nb = x["blocks"] - y["blocks"]
    out = set()
    O, P = collections.Counter(), collections.Counter()
    for c, d in ((s, O), (l, P)):
        for k, n in c.items():
            d[opname(k)] += n
    both = set(O) | set(P)
    if any(re.match(r"OP(PUSHSTATE|POPSTATE|NEWSTATE|PSTATE|DTOR\w+|CATCH\w*|EH\w*)$", o) for o in both):
        out.add("EH states")
    if any(o.startswith("OPMB") for o in both) or "OPINLINEARGS" in both:
        out.add("structure copy / by-value argument")
    nc = O["call"] - P["call"]
    if nc:
        out.add("source calls more" if nc > 0 else "lift calls more")
    elif O["call"]:
        out.add("call target's form")
    na = O["arg"] - P["arg"]
    if na:
        out.add("number of arguments")
    elif O["arg"]:
        out.add("argument's form")
    if "switch" in both:
        out.add("switch")
    ks = list(s) + list(l)
    if any("QUESTION" in k for k in ks):
        out.add("?: / boolean result")
    br = O["br"] - P["br"]
    if br:
        out.add("source has more branches" if br > 0 else "lift has more branches")
    elif O["br"]:
        out.add("a condition's form")
    elif nb:
        out.add("block structure")
    if any("cvt" in k for k in ks):
        out.add("a conversion")
    st, lt = [sum(n for k, n in c.items() if re.match(r"\S+ [\[g]", k)) for c in (s, l)]
    if st or lt:
        out.add("a store's form" if st == lt else "source stores more" if st > lt else "lift stores more")
    if not out and (s or l):
        out.add("other arithmetic / copies")
    return out, s, l


def analyse(va, x):
    p = load(va, x)
    if p is None:
        return None
    A, B = p
    if len(A.stmts()) + len(B.stmts()) > 1500:
        return dict(va=va, error="too big")
    need = needed(A, B)
    na, nb = norm(A), norm(B)
    d0 = dist(na, nb)
    r = dict(va=va, size=x["size"], status=x["status"], cls=x.get("cls"), bdiff=x["bdiff"], need=need, left=d0)
    if need is None:
        out, s, l = residue(na, nb)
        r["residue"] = sorted(out) or ["block structure"]
        r["src"], r["lift"] = dict(s), dict(l)
        r["affect"] = [k for k, _f, _d in NORMS if dist(norm(A, [k]), norm(B, [k])) > d0]
    else:
        r["affect"] = need
    oa, ob = {t.op for t in A.stmts()}, {t.op for t in B.stmts()}
    r["void"] = "OPRET" in ob and "OPRET" not in oa
    r["nonvoid"] = "OPRET" in oa and "OPRET" not in ob
    return r


def _one(t):
    try:
        return analyse(*t)
    except Exception as e:
        return dict(va=t[0], error="%s %s" % (type(e).__name__, str(e)[:100]))


def cmd_classify(a):
    import multiprocessing as mp
    res = results(a.arg)
    todo = [(va, x) for va, x in sorted(res.items()) if (x["status"] == "MATCH") == a.matched and x.get("bdiff") is not None]
    with mp.get_context("fork").Pool(a.jobs) as pool:
        rows = [r for r in pool.imap_unordered(_one, todo, chunksize=2) if r]
    err = [r for r in rows if "error" in r]
    rows = sorted([r for r in rows if "error" not in r], key=lambda r: r["va"])
    n = len(rows)
    print("%d differing functions, %d with both ILs analysed, %d errors %s" % (len(todo), n, len(err), err[:2]))
    json.dump(rows, open(os.path.join(a.arg[0], "classes_matched.json" if a.matched else "classes.json"), "w"))
    eq = [r for r in rows if r["need"] == []]
    full = [r for r in rows if r["need"]]
    print("same IL: %d (%.1f%%): %s" % (len(eq), 100.0 * len(eq) / n, [r["va"] for r in eq][:6]))
    print("equal after normalising: %d (%.1f%%)" % (len(full), 100.0 * len(full) / n))
    for k, v in collections.Counter("+".join(r["need"]) for r in full).most_common(25):
        print("   %3d %s %s" % (v, k, [r["va"] for r in full if "+".join(r["need"]) == k][:4]))
    print("%-70s %s" % ("class", "affects    sole"))
    for k, _f, d in NORMS:
        g = [r for r in rows if k in r["affect"]]
        s = [r for r in full if r["need"] == [k]]
        print("%-70s %4d %5.1f%% %4d %s" % (k + ": " + d, len(g), 100.0 * len(g) / n, len(s),
                                          [r["va"] for r in (s + sorted(g, key=lambda r: r["left"]))][:3]))
    rs = [r for r in rows if r["need"] is None]
    c = collections.Counter(k for r in rs for k in r["residue"])
    for k, v in c.most_common():
        s = [r for r in rs if r["residue"] == [k]]
        g = s + sorted([r for r in rs if k in r["residue"]], key=lambda r: r["left"])
        print("%-70s %4d %5.1f%% %4d %s" % ("* " + k, v, 100.0 * v / n, len(s), [r["va"] for r in g][:3]))
    print("void lifted as a value:", sum(r["void"] for r in rows), "value lifted as void:", sum(r["nonvoid"] for r in rows))


def load(va, x):
    p = os.path.join(x["dir"], "src", va + ".cpp")
    h = hashlib.md5(open(p).read().encode()).hexdigest()[:10]
    rp, lp = os.path.join(ILDIR, va + ".src.il"), os.path.join(ILDIR, "%s.%s.il" % (va, h))
    if not (os.path.exists(rp) and os.path.exists(lp)):
        return None
    return Func(open(rp).read().split("\n")), Func(open(lp).read().split("\n"))


def cmd_show(a, corp):
    res = results(a.arg[:1])
    for va in a.arg[1:]:
        x = res[va]
        A, B = load(va, x)
        print("==", va, x["status"], x.get("bdiff"), x.get("cls"), "size", x["size"], "needs", needed(A, B))
        if a.level == "full":
            A, B = norm(A, a.skip.split(",")), norm(B, a.skip.split(","))
        ra, rb = render(A), render(B)
        for op, i0, i1, j0, j1 in seqmatch.SequenceMatcher(None, ra, rb, autojunk=False).get_opcodes():
            for k in range(max(i1 - i0, j1 - j0)):
                print("%s %-70s | %s" % (" " if op == "equal" else "!", ra[i0 + k][:70] if i0 + k < i1 else "",
                                         rb[j0 + k][:80] if j0 + k < j1 else ""))


def compiled(x, r, path, img):
    """(lbench's score of the C++ at path under the run's flags for the row, our code) or (the error, None)."""
    import w8_score
    fl = x["flags"] + " /Z7"
    text = open(path).read()
    obj, log = w8_score.compile_one((path, fl, "lk_" + hashlib.md5((r["va"] + fl + text).encode()).hexdigest()[:12]))
    if obj is None:
        ls = (log or "").splitlines()
        return dict(status="CL-ERROR", err=next((l.strip()[-160:] for l in ls if " error " in l), "cl failed")), None
    return lbench.score(obj, r, img), bytes(lbench.obj_function(obj, "FUN_" + r["va"])[0])


def side(theirs, mine, va, width=52):
    """The original's code | ours, aligned by instruction with registers erased; ! = differs, ~ = a register or number."""
    import w8_diff
    A, B = w8_diff.dis(theirs, va), w8_diff.dis(mine, va)
    t = lambda i: "%x %s %s" % (i.address, i.mnemonic, i.op_str)
    out = []
    for op, i0, i1, j0, j1 in seqmatch.SequenceMatcher(None, [w8_diff.canon_ins(i) for i in A],
                                                       [w8_diff.canon_ins(i) for i in B], autojunk=False).get_opcodes():
        for k in range(max(i1 - i0, j1 - j0)):
            p, q = A[i0 + k] if i0 + k < i1 else None, B[j0 + k] if j0 + k < j1 else None
            m = "!" if op != "equal" else " " if p.op_str == q.op_str else "~"
            out.append("%s %-*s | %s" % (m, width, t(p) if p else "", t(q) if q else ""))
    return out


def source_text(r):
    """The function's own source: its definition, found by the symbol's name (else its `// @ 0x<va>` marker's region)."""
    if not os.path.exists(r["src"]):
        return "(no such file: %s)" % r["src"]
    text = open(r["src"], errors="replace").read()
    nm = re.match(r"[?_@]+([A-Za-z_]\w*)", r.get("sym") or "")
    ms = list(re.finditer(r"//\s*@\w*\s+0x0*([0-9a-f]+)", text, re.I))
    k = next((k for k, m in enumerate(ms) if int(m.group(1), 16) == int(r["va"], 16)), None)
    lo, hi = (ms[k].start(), ms[k + 1].start() if k + 1 < len(ms) else len(text)) if k is not None else (0, len(text))
    for m in re.finditer(r"\b%s\s*\(" % re.escape(nm.group(1)), text[lo:hi]) if nm else ():
        d = re.match(r"[^;{}]*\{", text[lo + m.start():hi])
        if d:                                     # a definition: to its closing brace
            i, n = lo + m.start() + d.end(), 1
            while i < hi and n:
                n += {"{": 1, "}": -1}.get(text[i], 0)
                i += 1
            if text.count("\n", lo + m.start(), i) < 2 and k is not None:
                break
            return text[text.rfind("\n", 0, lo + m.start()) + 1:i]
    return text[lo:hi]


def cmd_read(a, corp):
    res, rows, img = results(a.arg[:1]), {r["va"]: r for r in corp.rows}, corp.image()

    def go(va):
        x, r = res[va], rows[va]
        p = os.path.join(x["dir"], "src", va + ".cpp")
        out = ["== %s %s" % (va, {k: x.get(k) for k in ("status", "cls", "bdiff", "osz", "size", "ins", "variant", "flags")}),
               "---- source", source_text(r).strip(), "---- lifted C++", open(p).read().strip()]
        sc, mine = compiled(x, r, p, img)
        if mine is not None:
            out += ["---- original | ours"] + side(bytes(img.bytes_at(int(va, 16), r["size"])), mine, int(va, 16))
        try:
            A, B = load(va, x)
            for n, f, g in (("raw", A, B), ("normalised", norm(A), norm(B))):
                ra, rb = render(f), render(g)
                out.append("---- IL (%s) source | lifted" % n)
                for op, i0, i1, j0, j1 in seqmatch.SequenceMatcher(None, ra, rb, autojunk=False).get_opcodes():
                    out += ["%s %-78s | %s" % (" " if op == "equal" else "!", ra[i0 + k][:78] if i0 + k < i1 else "",
                                               rb[j0 + k][:110] if j0 + k < j1 else "") for k in range(max(i1 - i0, j1 - j0))]
        except Exception as e:
            out.append("---- no ILs: %s %s" % (type(e).__name__, str(e)[:100]))
        d = a.out or os.path.join(x["dir"], "read")
        os.makedirs(d, exist_ok=True)
        open(os.path.join(d, va + ".txt"), "w").write("\n".join(out) + "\n")
    with ThreadPoolExecutor(a.jobs) as ex:
        list(ex.map(go, a.arg[1:]))


def cmd_try(a, corp):
    res, rows, img = results(a.arg[:1]), {r["va"]: r for r in corp.rows}, corp.image()

    def go(p):
        va = os.path.basename(p).split(".")[0]
        sc, mine = compiled(res[va], rows[va], os.path.abspath(p), img)
        return p, va, sc, mine
    with ThreadPoolExecutor(a.jobs) as ex:
        for p, va, sc, mine in ex.map(go, a.arg[1:]):
            print("%-10s %-40s bdiff %s (was %s) size %s/%s %s %s" % (sc["status"], os.path.basename(p), sc.get("bdiff"), res[va].get("bdiff"),
                  sc.get("osz"), rows[va]["size"], sc.get("cls", ""), sc.get("err", "")))
            if a.code and mine is not None and sc["status"] != "MATCH":
                print("\n".join("    " + l for l in side(bytes(img.bytes_at(int(va, 16), rows[va]["size"])), mine, int(va, 16))))


def run_corpus(a):
    """The corpus file: --corpus (a name or a path), else the one the run's summary names, else spore."""
    if a.corpus:
        return a.corpus if os.path.exists(a.corpus) else os.path.join(ROOT, "work", "corpus", a.corpus + ".jsonl")
    for d in a.arg[:1]:
        p = os.path.join(d, "summary.json")
        f = json.load(open(p)).get("corpus_file") if os.path.exists(p) else None
        if f and os.path.exists(f):
            return f
    return CORPUS


def main(argv):
    ap = argparse.ArgumentParser(usage=__doc__.split("\n\n")[1])
    ap.add_argument("cmd")
    ap.add_argument("arg", nargs="*")
    ap.add_argument("--n", type=int, default=300)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--jobs", type=int, default=2)
    ap.add_argument("--limit", type=int)
    ap.add_argument("--level", default="full")
    ap.add_argument("--skip", default="")
    ap.add_argument("--out")
    ap.add_argument("--code", action="store_true", help="try: print the original's code | ours")
    ap.add_argument("--corpus")
    ap.add_argument("--ildir")
    ap.add_argument("--matched", action="store_true", help="the rows that match instead: the differences that do no harm")
    a = ap.parse_args(argv)
    if a.cmd == "rate":
        print("\n".join(rate(results(a.arg))))
        return
    if a.ildir:
        global ILDIR
        ILDIR = os.path.abspath(a.ildir)
    corp = corpusmod.Corpus(run_corpus(a)) if a.cmd in ("sample", "il", "read", "try") else None
    if a.cmd == "sample":
        rs, pop = sample(corp, a.n, a.seed)
        open(a.out, "w").write("\n".join(r["va"] for r in rs) + "\n")
        print(len(rs), "rows; population by band", pop)
    elif a.cmd == "il":
        cmd_il(a, corp)
    elif a.cmd == "read":
        cmd_read(a, corp)
    elif a.cmd == "try":
        cmd_try(a, corp)
    elif a.cmd == "show":
        cmd_show(a, corp)
    elif a.cmd == "classify":
        cmd_classify(a)


if __name__ == "__main__":
    main(sys.argv[1:])
