#!/usr/bin/env python3
"""A miss split in two: did the lifter's C++ give c2 the IL that lift2il read from the original's code?

usage: liftil.py one CORPUS VA [--run RUNDIR] [--src FILE] [--full]    the differences of one function, first one first
       liftil.py batch CORPUS --run RUNDIR [--n 200] [--seed S] [--status DIFF] [--vas FILE] [--jobs 2] [--out FILE]
       liftil.py show OUT.jsonl                                        the split of a batch, again
       liftil.py noopt CORPUS [VA..] --run RUNDIR                        the run's C++ through a c2 whose optimizer is off

Per function, one traced compile (lift.trace's hook at Lower's entry) and three ILs:
  want  lift2il's reading of the original's bytes
  ours  c2's IL at Lower's entry for the lifted C++
  back  lift2il's reading of our own compiled bytes
`want` / `ours` are different dialects (names, lea, types, order), so both become the same thing first: effects
(stores, calls, branches, returns, values merging at joins) holding expression trees, names resolved by reaching
definitions, blocks walked from the entry along both graphs (so block order, jumps and tail merges do not count).
`want` / `back` are one dialect: where they differ, our code reads differently from the original's.

  verdict    want = ours   want = back
  same       any           yes           our code computes what the original computes: the difference is copies and
                                         temporaries, registers, scheduling, block order, the frame (want / ours may
                                         still differ: then that is this tool's translation between the dialects)
  lower      yes           no            same IL at Lower, code that reads differently: what c2 did after Lower
  il         no            no            some difference is at one place of the original in both: the C++ did not give
                                         that IL (the emitter, the front end or the optimiser)
  mixed      no            no            two differences with nothing in common: undecided
A difference is one of: flow (a branch, call or return against another), cond (a branch's condition), call (target or
arguments), store (a store of another value or place), lost (a store ours has not), frame (a lost store to a local: an
object the lifter split), extra (a store the original has not), value (a value merging at a join), copy (only copies and
constants at joins), ret, loads (how often a value is read from memory).
noopt is the nearest thing to injecting the lift's IL: a private copy of c2 15.00.30729.1 (work/liftil-noopt)
with GlobalOptimize's two block sweeps (CSE, copy propagation), its loop passes and the unroller skipped, so that what
the C++ says reaches Lower nearly as written. A MATCH there and a DIFF from the ordinary c2: the original was read right
and the C++ says it, and c2's optimizer undoes it (a load merged, an induction variable rebuilt).
What it cannot see: the order of stores and loads, an unsound reading of the original that both sides share.
"""
import argparse, collections, json, os, random, re, struct, subprocess, sys
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
ROOT = os.path.dirname(HERE)

M32 = 0xFFFFFFFF
NEG = {"e": "ne", "ne": "e", "l": "ge", "ge": "l", "g": "le", "le": "g", "b": "ae", "ae": "b", "a": "be", "be": "a",
       "s": "ns", "ns": "s", "p": "np", "np": "p", "o": "no", "no": "o"}
BIN = {"add": "add", "OPADD": "add", "sub": "sub", "OPSUB": "sub", "and": "and", "OPAND": "and", "or": "or",
       "OPOR": "or", "xor": "xor", "OPXOR": "xor", "OPMUL": "mul", "imul": "mul", "shl": "shl", "OPSHL": "shl",
       "shr": "shr", "sar": "sar", "OPSHR": "shr", "OPSAR": "sar", "OPDIV": "div", "OPMOD": "mod", "OPREM": "mod",
       "OPMULHI": "mulhi", "rol": "rol", "ror": "ror", "OPROTL": "rol", "OPROTR": "ror", "inc": "inc", "dec": "dec"}
INTRIN = {"93": "sqrt"}
COPY = {"OPASSIGN", "mov", "movzx", "movsx", "OPPAREN", "lea", "OPLEA"}
VA_RE = re.compile(r"(?:^|[?_@])(?:ga|g|FUN|gt|thunk)_([0-9a-f]{8})")


def typ(t):
    """A type code as (float?, bytes, unsigned?): 1004 -> int, 2004 -> unsigned, 5004 / e004 -> float."""
    if not t or len(t) != 4:
        return (False, 4, False)
    try:
        n = int(t[2:], 16)
    except ValueError:
        n = 4
    return (t[0] in "45e" and n in (4, 8), n, t[0] == "2")


# ------------------------------------------------------------------------------------------------------ one IL, read

def tok_real(t):
    m = re.search(r"__real@[0-9a-f]+", t)
    return m.group(0) if m else None


class IL:
    """The lines of one function's IL as blocks of effects.  `rodata(va)` -> 4 / 8 bytes of a constant, or None."""

    def __init__(self, lines, rodata=None, alias=None, free=False, side="want"):
        import il2c
        self.alias, self.free, self.side, self.mine = alias or {}, free, side, side == "ours"
        self.rodata = rodata or (lambda va, n: None)
        self.lines = [l for l in lines if l[:2] in ("I ", "L ", "C ")]
        self.ins = []                           # dict(op, dsts, srcs, notes, line, pos, text)
        self.label = {}                         # label -> instruction index
        self.cases = collections.defaultdict(list)
        for l in self.lines:
            f = l.split()
            if l[0] == "L":
                self.label["L" + f[1].lstrip("L")] = len(self.ins)
                continue
            if l[0] == "C":
                self.cases[f[1]].append((int(f[2]), int(f[3]), f[4]))
                continue
            p = il2c.parse_line(l)
            p["pos"] = f[1]
            p["id"] = len(self.ins)
            self.ins.append(p)
        self.written = {self.base(d) for p in self.ins for d in p["dsts"] if not d.startswith("[")}
        self.taken = set()                      # names whose address is taken: memory, not values
        for p in self.ins:
            for k, s in enumerate(p["srcs"]):
                if p["notes"].get("s%d" % k) == "&" and not s.startswith("["):
                    self.taken.add(self.base(s))
            for s in p["srcs"] + p["dsts"]:
                if s.startswith("["):
                    for m in re.finditer(r"(?:^\[|\+)([A-Za-z_?$][\w?$@]*)(?=[+\]])", s):
                        self.taken.add(self.alias.get(m.group(1), m.group(1)))
        for p in self.ins:                      # lift2il's memcpy: a store, not a call
            m = re.search(r"\?__lift_(\w+?)@@", p["text"]) if p["op"] == "OPCALL" else None
            if m and m.group(1) == "memcpy" and len(p["srcs"]) > 3:
                p["op"], p["dsts"] = "OPLIFTCPY", []
            elif m and p["dsts"]:
                p["op"], p["intr"] = "OPLIFT", m.group(1)
        self.flow()
        self.reach()
        self.memo = {}

    def base(self, tok):
        t = tok.split("=", 1)[1] if re.match(r"^(?:e?[a-d]x|e?[sd]i|e?bp|[a-d][lh]|xmm\d)=", tok) else tok
        t = t.rsplit(":", 1)[0] if re.search(r":[0-9a-f]{1,4}$", t) else t
        return self.alias.get(t, t)

    @staticmethod
    def ty(tok):
        m = re.search(r":([0-9a-f]{4})$", tok)
        return m.group(1) if m else "1004"

    # ---- control flow

    def flow(self):
        n = len(self.ins)
        self.succ, self.kind = [[] for _ in range(n)], [None] * n
        tgt = lambda p: next((v for k, v in sorted(p["notes"].items()) if re.match(r"^[sd]\d+$", k) and v.startswith("L")),
                             None)
        for i, p in enumerate(self.ins):
            op = p["op"]
            nx = [i + 1] if i + 1 < n else []
            if op in ("OPGOTO", "jmp"):
                t = tgt(p)
                self.succ[i] = [self.label[t]] if t in self.label and self.label[t] < n else []
                self.kind[i] = "goto"
            elif op == "OPBRANCH" or (op.startswith("j") and op != "jmp"):
                t = tgt(p)
                self.succ[i] = [self.label.get(t, n), i + 1]
                if p["notes"].get("fneg") == "1":
                    p["notes"]["cc"] = NEG.get(p["notes"].get("cc"), "?")
                self.kind[i] = "br"
            elif op == "OPSWITCH":
                self.kind[i] = "sw"
                cs = []
                if "sw" in p["notes"]:
                    for c in p["notes"]["sw"].split(","):
                        v, _, l = c.partition(":")
                        cs.append((int(v), int(v), l))
                    df = p["notes"].get("def")
                else:
                    cs, df = self.cases.get(p["pos"], []), p["notes"].get("default")
                p["cases"] = [(a, b, self.label.get(l, n)) for a, b, l in cs]
                p["default"] = self.label.get(df, n)
                self.succ[i] = sorted(set([t for _a, _b, t in p["cases"]] + [p["default"]]))
            elif op == "OPRET":
                self.kind[i] = "ret"
            else:
                self.succ[i] = nx
                if op == "OPCALL":
                    self.kind[i] = "call"
            if op == "OPSWITCH" and i and self.kind[i - 1] == "br" and self.succ[i - 1][0] == p["default"] and \
                    i not in self.label.values():
                self.kind[i - 1], self.succ[i - 1] = None, [i]
            self.succ[i] = [s for s in self.succ[i] if s < n] if self.kind[i] not in ("br", "sw") else self.succ[i]

    def reach(self):
        """Reaching definitions: for an instruction and a name, the set of definitions that reach its use."""
        n = len(self.ins)
        self.defs = collections.defaultdict(list)
        self.dname = [[] for _ in range(n)]
        for i, p in enumerate(self.ins):
            for d in p["dsts"]:
                b = self.base(d)
                if not d.startswith("[") and not b.startswith(("pas", "?g")) and b not in self.taken:
                    self.dname[i].append(b)
                    self.defs[b].append(i)
        multi = set(self.defs)
        read = {self.base(x) for p in self.ins for x in p["srcs"] if not x.startswith("[")} | {
            self.alias.get(x, x) for p in self.ins for t in p["srcs"] + p["dsts"] if t.startswith("[")
            for x in re.findall(r"[A-Za-z_?$][\w?$@]*", t)}
        self.unread = {b for b in multi if re.match(r"^(s\d+|=fr\d+|_(?:v_)?l\d+)$", b) and b not in read}   # a store to a symbol in memory
        preds = [[] for _ in range(n)]
        for i in range(n):
            for s in self.succ[i]:
                if s < n:
                    preds[s].append(i)
        # per name: forward propagation from each definition (functions are small)
        self.rd = [dict() for _ in range(n)]     # at entry of i: name -> frozenset of defs (-1: the entry)
        for b in multi:
            at = [set() for _ in range(n)]
            if n:
                work = [(0, -1)]
            while work:
                i, d = work.pop()
                if d in at[i]:
                    continue
                at[i].add(d)
                out = i if b in self.dname[i] else d
                for s in self.succ[i]:
                    if s < n:
                        work.append((s, out))
            for i in range(n):
                if at[i]:
                    self.rd[i][b] = frozenset(at[i])

    # ---- values

    def lin(self, terms, c):
        out = collections.Counter()
        for t, k in terms:
            if t[0] == "c":
                c += t[1] * k
            elif t[0] == "lin":
                c += t[2] * k
                for x, kk in t[1]:
                    out[x] += kk * k
            else:
                out[t] += k
        c = c & M32
        for x in list(out):                     # signed x / constant: q + (q >>u 31), q = mulhi(x, M) >> s
            if x[0] in ("shr", "sar") and x[2] == ("c", 31) and out.get(x[1]) == out[x] * (1 if x[0] == "shr" else 1):
                q, sh = x[1], 0
                if q[0] == "sar" and q[2][0] == "c":
                    q, sh = q[1], q[2][1]
                add = 0
                if q[0] == "lin" and len(q[1]) == 2 and q[2] == 0:     # mulhi(x, M) + x
                    mh = [(y, k) for y, k in q[1] if y[0] == "mulhi"]
                    ot = [(y, k) for y, k in q[1] if y[0] != "mulhi"]
                    if mh and ot and mh[0][1] == 1 and ot[0][0] in mh[0][0][1:]:
                        q, add = mh[0][0], 1 if ot[0][1] == 1 else -1
                if q[0] == "mulhi" and "c" in (q[1][0], q[2][0]):
                    y, k = (q[1], q[2][1]) if q[2][0] == "c" else (q[2], q[1][1])
                    k = (k - (1 << 32) if k >> 31 else k) + add * (1 << 32)
                    if k:
                        kk = out.pop(x)
                        out.pop(x[1])
                        d = round((1 << 32 + sh) / k)
                        out[("div", y, ("c", d & M32))] += kk
        items = tuple(sorted(((x, k) for x, k in out.items() if k & M32), key=repr))
        if not items:
            return ("c", c)
        if c == 0 and len(items) == 1 and items[0][1] == 1:
            return items[0][0]
        return ("lin", items, c)

    def name(self, i, n):
        """The value of a name at instruction i."""
        if n in self.taken:
            m = re.match(r"^_a(\d+)$", n)
            if m:
                return ("in", n[1:])
            return ("ld", "4", self.local(n))
        ds = self.rd[i].get(n)
        if not ds or ds == {-1}:
            if self.mine and re.match(r"^t\d+$", n) and n not in self.defs:      # a call's result read as a byte: another temporary
                c = next((j for j in range(i - 1, -1, -1) if self.ins[j]["op"] == "OPCALL"), None)
                if c is not None:
                    return self.value(c)
            return self.inval(n)
        real = [d for d in ds if d >= 0]
        if len(ds) == 1:
            return self.value(real[0])
        if len(real) == len(ds):                # every definition the same constant
            k = {self.ins[d]["srcs"][0] if self.ins[d]["op"] in ("OPASSIGN", "mov") and self.ins[d]["srcs"] else "" for d in real}
            if len(k) == 1 and re.match(r"^-?\d+:[0-9a-f]+$", next(iter(k))):
                return self.value(real[0])
        self.phis.add(ds - {-1})
        return ("phi",)

    def inval(self, n):
        m = re.match(r"^_(?:a(\d+)|self|this)$", n)
        if n in ("_self", "_this"):
            return ("in", "this")
        if m:
            return ("in", "a" + m.group(1))
        if n.startswith("=fr") or re.match(r"^_(?:v_)?l\d+$", n):
            return ("ld", "4", self.local(n))
        if re.match(r"^s\d+$", n) or self.free:
            return ("s", n)
        return ("in", n.lstrip("_"))

    def local(self, n):
        """A frame variable's address: the original's by its offset; ours by its name until an offset is found for it."""
        m = re.match(r"^=fr(\d+)$", n) or (self.side == "want" and re.match(r"^_l(\d+)$", n))
        if m:
            return ("lin", ((("frame",), 1),), -int(m.group(1)) & M32)
        m = re.match(r"^_a(\d+)$", n)
        if m:
            return ("lin", ((("frame",), 1),), int(m.group(1)))
        return ("fr", n)

    phis = None

    def value(self, i):
        """The value instruction i computes."""
        if i in self.memo:
            return self.memo[i]
        self.memo[i] = ("loop",)
        v = self._value(i)
        if len(repr(v)) > 1500:                 # a value this big is compared by its shape's hash
            import hashlib
            v = ("big", hashlib.md5(repr(v).encode()).hexdigest()[:8])
        self.memo[i] = v
        return v

    def sym(self, n):
        m = VA_RE.search(n)
        if m:
            return ("c", int(m.group(1), 16))
        return ("s", n) if self.free else ("sym", n)

    def is_sym(self, n):
        return n not in self.defs and (n.startswith(("?", "$")) or bool(VA_RE.search(n)) or
                                       n.startswith(("__real@", "__imp_")))

    def ea(self, i, t):
        """The address inside a memory operand's brackets."""
        body = t[t.index("[") + 1:t.rindex("]")]
        terms, c = [], 0
        for part in re.split(r"\+(?=[^\]])", body):
            part = part.strip()
            if not part:
                continue
            m = re.match(r"^(-?\d+)$", part)
            if m:
                c += int(m.group(1))
                continue
            m = re.match(r"^(.*?)(?:\*(\d+))?$", part)
            nm, k = m.group(1), int(m.group(2) or 1)
            b = self.base(nm)
            if self.is_sym(b):
                v = self.sym(b)
            elif b in self.taken and ":" not in nm:
                v = self.local(b)
            else:
                v = self.name(i, b)
            terms.append((v, k))
        return self.lin(terms, c)

    def load(self, addr, ty):
        f, n, u = typ(ty)
        if addr[0] == "c" and f:
            b = self.rodata(addr[1], n)
            if b:
                return ("fc", "%.9g" % struct.unpack("<f" if n == 4 else "<d", b)[0])
        return ("ld", ("f%d" if f else "%d") % n, addr)

    def operand(self, i, t, note=None):
        ty = self.ty(t)
        if t.startswith("["):
            a = self.ea(i, t)
            return a if note == "&" else self.load(a, ty)
        b = self.base(t)
        if re.match(r"^-?\d+$", b):
            return ("fc", "%.9g" % int(b)) if typ(ty)[0] else ("c", int(b) & M32)
        if b.startswith("fconst") or (note and re.match(r"^-?(\d|1\.#|inf|nan)", note)):
            try:
                return ("fc", "%.9g" % float((note or b.partition("=")[2]).split("(")[0]))
            except ValueError:
                return ("fc", note)
        if tok_real(t):
            b = tok_real(t)
            h = b[7:].split("@")[0]
            try:
                by = bytes.fromhex(h)[::-1]
                return ("fc", "%.9g" % struct.unpack("<f" if len(by) == 4 else "<d", by)[0])
            except (ValueError, struct.error):
                return ("fc", b)
        if note and re.match(r"^L[0-9a-f]+$", note):
            return ("label",)
        if self.is_sym(b):
            s = self.sym(b)
            return s if note or b.startswith("?ga_") else self.load(s, ty)
        if note == "&":
            return self.local(b)
        m = re.match(r"^(.*?)([+-]\d+)$", b)
        if m and m.group(1) not in self.defs:
            b = m.group(1)
        return self.name(i, b)

    def src(self, i, k):
        p = self.ins[i]
        return self.operand(i, p["srcs"][k], p["notes"].get("s%d" % k))

    def cond(self, i, cc, a, b, u, f):
        """A condition as (kind, x, y, swapped): kinds e, l (signed), b (unsigned)."""
        cc = cc or "?"
        sw = False
        if cc.startswith("!"):
            sw, cc = True, cc[1:]
        if f:                                   # a float compare: below / above are less / greater
            cc = {"b": "l", "be": "le", "a": "g", "ae": "ge"}.get(cc, cc)
        elif u:
            cc = {"l": "b", "le": "be", "g": "a", "ge": "ae"}.get(cc, cc)
        if cc in ("s", "ns"):
            cc = {"s": "l", "ns": "ge"}[cc]
        if cc in ("ne", "ge", "g", "ae", "a"):  # g, a: to le, be and from there to l, b with the sides exchanged
            sw, cc = not sw, NEG[cc]
        if cc in ("le", "be"):
            cc, a, b, sw = {"le": "l", "be": "b"}[cc], b, a, not sw
        if a[0] == "c" and cc in "lb" and b[0] != "c" and not f:          # K < y  is  !(y < K + 1)
            k = (a[1] + 1) & M32
            if k != (0x80000000 if cc == "l" else 0):
                a, b, sw = b, ("c", k), not sw
        if cc == "b" and b == ("c", 1):
            cc, b = "e", ("c", 0)
        if cc == "e":
            a, b = sorted((a, b), key=repr)
            if a[0] == "c" and b[0] != "c":
                a, b = b, a
            if b == ("c", 0) and a[0] == "lin":   # x - y == 0
                neg = [(x, k) for x, k in a[1] if k & 0x80000000 or k < 0]
                pos = [(x, k) for x, k in a[1] if not (k & 0x80000000 or k < 0)]
                if len(neg) == 1 and len(pos) == 1 and a[2] == 0:
                    a, b = sorted((pos[0][0], neg[0][0]), key=repr)
                elif not neg and len(pos) == 1 and pos[0][1] == 1:
                    a, b = pos[0][0], ("c", -a[2] & M32)
        return cc, a, b, sw

    def cmpof(self, i):
        """The compare a branch / select at i reads: (a, b, unsigned, float)."""
        p = self.ins[i]
        for k, s in enumerate(p["srcs"]):
            if s.endswith(":9000"):
                ds = self.rd[i].get(self.base(s)) or ()
                for d in ds:
                    if d >= 0 and self.ins[d]["srcs"]:
                        q = self.ins[d]
                        a = self.src(d, 0)
                        b = self.src(d, 1) if len(q["srcs"]) > 1 else ("c", 0)
                        ts = [typ(self.ty(x)) for x in q["srcs"][:2]]
                        if q["op"] in ("test", "OPTEST"):
                            a, b = (a if a == b else self.bitop("and", a, b)), ("c", 0)
                        return a, b, any(t[2] for t in ts), any(t[0] for t in ts)
        return ("?",), ("?",), False, False

    def bitop(self, op, a, b):
        if a[0] == "c" and b[0] == "c":
            x, y = a[1], b[1]
            r = {"and": x & y, "or": x | y, "xor": x ^ y}[op]
            return ("c", r)
        a, b = sorted((a, b), key=repr)
        if op == "xor" and a == b:
            return ("c", 0)
        return (op, a, b)

    def _value(self, i):
        p = self.ins[i]
        op, srcs = p["op"], p["srcs"]
        dty = self.ty(p["dsts"][0]) if p["dsts"] else "1004"
        f = typ(dty)[0] or any(typ(self.ty(s))[0] for s in srcs)
        if op == "OPCALL":
            return ("call", self.target(i))
        if op in ("lea", "OPLEA"):
            return self.operand(i, srcs[0], "&")
        if op in ("OPCONVERT", "OPCVT", "cdq") or (op in COPY and srcs):
            v = self.src(i, 0)
            fs, ns, _ = typ(self.ty(srcs[0]))
            fd, nd, _ = typ(dty)
            if op != "lea" and fs != fd and v[0] not in ("c", "fc"):
                return ("toint" if fs else "tofloat", v)
            if not fs and not fd and ns < nd and v[0] not in ("c", "ld", "call") and op != "OPPAREN":
                return ("ext%d" % ns, v)
            if not fs and not fd and ns > nd and nd < 4:
                return v
            return v
        if op == "OPCMP" or dty == "9000":
            return ("flags",)
        if op in ("OPNEG", "neg"):
            v = self.src(i, 0)
            return ("fneg", v) if f else self.lin([(v, -1)], 0)
        if op in ("OPNOT", "not"):
            return ("not", self.src(i, 0))
        if op in BIN and len(srcs) >= 2 or op in ("inc", "dec"):
            o = BIN[op]
            a = self.src(i, 0)
            b = self.src(i, 1) if len(srcs) > 1 else ("c", 1)
            o = {"inc": "add", "dec": "sub"}.get(o, o)
            if op == "OPSHR" and not typ(self.ty(srcs[0]))[2]:
                o = "sar"
            if o == "shr" and a[0] == "mulhi" and b[0] == "c" and "c" in (a[1][0], a[2][0]):   # x / constant
                x, k = (a[1], a[2][1]) if a[2][0] == "c" else (a[2], a[1][1])
                if k:
                    return ("div", x, ("c", ((1 << 32 + b[1]) + k // 2) // k))
            if f:
                return ("f" + o,) + (tuple(sorted((a, b), key=repr)) if o in ("add", "mul") else (a, b))
            if o == "add":
                return self.lin([(a, 1), (b, 1)], 0)
            if o == "sub":
                return self.lin([(a, 1), (b, -1)], 0)
            if o == "mul" and (a[0] == "c" or b[0] == "c"):
                if a[0] == "c":
                    a, b = b, a
                return self.lin([(a, b[1])], 0)
            if o == "shl" and b[0] == "c":
                return self.lin([(a, 1 << (b[1] & 31))], 0)
            if o in ("and", "or", "xor"):
                return self.bitop(o, a, b)
            if o == "mul":
                return ("mul",) + tuple(sorted((a, b), key=repr))
            return (o, a, b)
        if op == "OPSETCC":
            f2 = any(typ(self.ty(s))[0] for s in srcs)
            if any(s.endswith(":9000") for s in srcs):
                a, b, u, f2 = self.cmpof(i)
            else:
                a, b, u = self.src(i, 0), self.src(i, 1), any(typ(self.ty(s))[2] for s in srcs)
            c = self.cond(i, p["notes"].get("cc"), a, b, u, f2)
            return self.select(c, ("c", 0xFFFFFFFF if p["notes"].get("neg") else 1), ("c", 0))
        if op in ("OPSELECT", "OPQUESTION"):
            if any(s.endswith(":9000") for s in srcs):
                a, b, u, f2 = self.cmpof(i)
                r = [self.src(i, k) for k, s in enumerate(srcs) if not s.endswith(":9000")]
            else:
                a, b = self.src(i, 0), self.src(i, 1)
                u = any(typ(self.ty(s))[2] for s in srcs[:2])
                f2 = any(typ(self.ty(s))[0] for s in srcs[:2])
                r = [self.src(i, k) for k in range(2, len(srcs))]
            r = (r + [("c", 1), ("c", 0)])[:2] if len(r) >= 2 else [("c", 1), ("c", 0)]
            return self.select(self.cond(i, p["notes"].get("cc"), a, b, u, f2), r[0], r[1])
        if op == "OPLIFT":
            if p["intr"].startswith(("Sse", "X87")):
                return ("asm",)
            return ("op", p["intr"]) + tuple(self.argval(i, k) for k in range(1, len(srcs)))
        if op in ("OPASM", "OPASMBLK"):
            return ("asm",)
        if op == "OPINTRINSIC" and p["notes"].get("intrin") in INTRIN:
            return ("op", INTRIN[p["notes"]["intrin"]]) + tuple(self.src(i, k) for k in range(len(srcs)))
        return ("op", op.lower(), p["notes"].get("intrin", "")) + tuple(self.src(i, k) for k in range(len(srcs)))

    @staticmethod
    def select(c, x, y):
        cc, a, b, sw = c
        if sw:
            x, y = y, x
        return ("sel", cc, a, b, x, y)

    def target(self, i):
        p = self.ins[i]
        n = p["notes"].get("s0", "")
        n = self.alias.get(n, n)
        if not p["srcs"]:
            return ("?",)
        b = n if n and n != "&" else self.base(p["srcs"][0])
        m = VA_RE.search(b)
        if not p["srcs"][0].startswith("[") and (m or self.is_sym(self.base(p["srcs"][0])) or (n and n != "&")):
            if m and re.search(r"\?g_[0-9a-f]{8}", b):
                return self.src(i, 0)
            return ("fn", m.group(1)) if m else ("s", b) if self.free else ("fn", b)
        return self.src(i, 0)

    # ---- effects

    def effect(self, i):
        """(class, value) of instruction i if it has an effect, else None."""
        p = self.ins[i]
        if p["op"] in ("OPCMP", "OPARG", "OPCALL", "OPRET", "OPBRANCH", "OPSWITCH", "OPGOTO", "jmp", "OPNOP"):
            return None
        for d in p["dsts"]:
            b = self.base(d)
            if b in self.unread:
                if any(q["op"] in ("OPASM", "OPASMBLK") for q in self.ins):
                    return None             # an inline-asm helper's operand
                return ("store", (("s", b) if b[0] == "s" else self.local(b), typ(self.ty(d))[1], self.value(i)))
            if p["op"] == "OPMBASSIGN" and p["srcs"]:
                a = self.ea(i, d) if d.startswith("[") else self.sym(b) if self.is_sym(b) else self.local(b)
                t = p["srcs"][0]
                v = self.ea(i, t) if t.startswith("[") else self.name(i, self.base(t)) if not self.is_sym(
                    self.base(t)) else self.sym(self.base(t))
                return ("store", (a, int(self.ty(d)[1:], 16) if re.search(r":[0-9a-f]{4}$", d) else 0, ("bytes", v)))
            if d.startswith("[") or self.is_sym(b) or b in self.taken:
                if d.startswith("["):
                    a = self.ea(i, d)
                elif self.is_sym(b):
                    a = self.sym(b)
                else:
                    a = self.local(b)
                f, n, _u = typ(self.ty(d))
                v = self.value(i)
                if f and v[0] == "c":            # a float's bits stored as an integer, or the other way
                    pass
                if v[0] == "c" and n < 4:
                    v = ("c", v[1] & ((1 << 8 * n) - 1))
                if v[0] == "fc" and n == 4:
                    try:
                        v = ("c", struct.unpack("<I", struct.pack("<f", float(v[1])))[0])
                    except (ValueError, OverflowError, struct.error):
                        pass
                return ("store", (a, n, v))
        if p["op"] == "OPLIFTCPY":
            d, s, n = (self.argval(i, k) for k in (1, 2, 3))
            return ("store", (d, n[1] if n[0] == "c" else 0, ("bytes", s)))
        if i in self.feeds:
            return ("value", self.value(i))
        return None

    def argval(self, i, k):
        ds = [d for d in self.rd[i].get(self.base(self.ins[i]["srcs"][k])) or () if d >= 0]
        return self.src(max(ds), 0) if ds and self.ins[max(ds)]["srcs"] else ("?",)

    def analyse(self, rets=True):
        """Every value once: self.phis (sets of definitions that merge) and self.feeds (their members)."""
        self.phis = set()
        self.feeds = {}
        live = set()
        for i, p in enumerate(self.ins):
            if p["op"] == "OPRET" and not rets:
                continue
            if p["op"] in ("OPCMP", "OPARG", "OPCALL", "OPRET", "OPBRANCH", "OPSWITCH") or any(
                    d.startswith("[") or self.is_sym(self.base(d)) or self.base(d) in self.taken for d in p["dsts"]):
                live.add(i)
        done = set()
        self.memo = {}
        while live - done:                      # definitions feeding a merged value are live in turn
            for i in sorted(live - done):
                done.add(i)
                for k in range(len(self.ins[i]["srcs"])):
                    self.src(i, k)
                for d in self.ins[i]["dsts"]:
                    if d.startswith("["):
                        self.ea(i, d)
            for ph in self.phis:
                for d in ph:
                    self.feeds[d] = True
                    if d not in done:
                        live.add(d)
            for i in list(live - done):
                self.value(i)
        self.loads = collections.Counter()
        for i, p in enumerate(self.ins):
            for k, s in enumerate(p["srcs"]):
                nt = p["notes"].get("s%d" % k)
                if nt is None and (s.startswith("[") or self.is_sym(self.base(s))) and p["op"] not in ("lea", "OPMBASSIGN"):
                    v = self.src(i, k)
                    if v[0] == "ld":
                        self.loads[v] += 1

    def seg(self, i, frm=None):
        """From instruction i to the next barrier: (stores, values, loads, barrier kind, its index, next places)."""
        st, vals, seen = [], [], set()
        if frm is not None and frm in self.feeds:
            vals.append((self.value(frm), frm))
        n = len(self.ins)
        while i < n and i not in seen:
            seen.add(i)
            k = self.kind[i]
            if k in ("br", "sw", "call", "ret"):
                return st, vals, k, i
            e = self.effect(i)
            if e:
                (st if e[0] == "store" else vals).append((e[1], i))
            i = self.succ[i][0] if self.succ[i] else n
        return st, vals, ("end" if i >= n else "loop"), i

    def args(self, i):
        """A call's arguments, `this` first."""
        p = self.ins[i]
        out = []
        for k, s in enumerate(p["srcs"][1:], 1):
            if self.base(s).startswith("pas") or s.endswith(":8000"):
                continue
            b = self.base(s)
            ds = self.rd[i].get(b) or ()
            if any(d >= 0 and self.ins[d]["op"] == "OPARG" for d in ds):
                d = max(ds)
                q = self.ins[d]
                out.append(self.src(d, 0) if q["srcs"] else ("?",))
            elif p["op"] == "OPCALL":
                out.append(self.src(i, k))
        return out


# ------------------------------------------------------------------------------------------------------ two ILs

def show(v, depth=0):
    """A value, short."""
    k = v[0]
    if depth > 7:
        return ".."
    s = lambda x: show(x, depth + 1)
    if k == "c":
        n = v[1]
        return str(n - (1 << 32) if n >= 0xFFFF0000 else n) if n < 4096 or n >= 0xFFFF0000 else "0x%x" % n
    if k == "in":
        return v[1] if len(v) > 1 else "in"
    if k == "fn":
        return "FUN_" + v[1] if len(v) > 1 and re.match(r"^[0-9a-f]{8}$", v[1]) else v[1] if len(v) > 1 else "fn"
    if k == "fr":
        return "&" + v[1].lstrip("_")
    if k == "frame":
        return "fp"
    if frame_at(v):
        return "&l%d" % frame_at(v)
    if k == "fc":
        return v[1] + "f"
    if k == "ld":
        if frame_at(v[2]):
            return ("" if v[1] == "4" else v[1] + ":") + "l%d" % frame_at(v[2])
        return "%s[%s]" % ("" if v[1] == "4" else v[1] + ":", s(v[2]))
    if k == "lin":
        sg = lambda n: n - (1 << 32) if n >= 0x80000000 else n
        parts = [("-" + s(x) if sg(n) == -1 else s(x) if n == 1 else "%s*%d" % (s(x), sg(n))) for x, n in v[1]]
        return "(%s%s)" % (" + ".join(parts), "%+d" % sg(v[2]) if v[2] and abs(sg(v[2])) < 65536 else
                           " + 0x%x" % v[2] if v[2] else "")
    if k == "sel":
        return "(%s %s %s ? %s : %s)" % (s(v[2]), {"e": "==", "l": "<", "b": "<u"}.get(v[1], v[1]), s(v[3]), s(v[4]), s(v[5]))
    return "%s(%s)" % (k, ", ".join(s(x) if isinstance(x, tuple) else str(x) for x in v[1:]))


def known(v, env):
    """A value with what the branches before it proved (x == constant) put in."""
    for x, c in env:
        if v == x:
            return c
    if not env or v[0] in ("c", "fn", "in"):
        return v
    out = tuple(known(x, env) if isinstance(x, tuple) and x and isinstance(x[0], str) else x for x in v)
    return out


TRIVIAL = ("c", "phi", "in", "call", "fc", "s")


def unify(a, b, env):
    """Can ours (b) be the original's (a), its unknown names ("s", name) standing for leaves of a?  Fills env."""
    if a == b:
        return True
    if b[0] == "s":
        al = None
        if a[0] == "in" and re.match(r"^a\d+$|^this$", a[1]) and (a[1], b[1]) != ("this", ""):
            al = "_" + a[1]
        elif a[0] == "ld" and a[2][0] == "c" and a[2][1] > 0x10000:
            al = "?g_%08x@@3HA" % a[2][1]
        elif a[0] == "c" and a[1] > 0x10000:
            al = "?g_%08x@@3HA" % a[1]
        elif a[0] == "fn":
            al = "?FUN_%s@@YAXXZ" % a[1]
        elif frame_at(a if a[0] == "lin" else a[2] if a[0] == "ld" else a) is not None:
            al = "=fr%d" % frame_at(a if a[0] == "lin" else a[2])
        if al is None or env.get(b[1], al) != al:
            return False
        env[b[1]] = al
        return True
    fb = [x for x, k in b[1] if x[0] == "fr" and k == 1] if b[0] == "lin" else [b] if b[0] == "fr" else []
    if len(fb) == 1 and a[0] == "lin":          # our frame variable at the original's offset
        ra = [x for x in a[1] if x != (("frame",), 1)]
        rb = [x for x in b[1] if x[0] != fb[0]] if b[0] == "lin" else []
        c = a[2] - (b[2] if b[0] == "lin" else 0)
        c -= 1 << 32 if c >= 1 << 31 else 0
        if len(ra) == len(a[1]) - 1 and sorted(ra, key=repr) == sorted(rb, key=repr) and c < 0 and \
                env.get(fb[0][1], "=fr%d" % -c) == "=fr%d" % -c:
            env[fb[0][1]] = "=fr%d" % -c
            return True
        return False
    if a[0] != b[0] or len(a) != len(b):
        return False
    if a[0] == "lin":
        ta, tb = [x for x in a[1] if x not in b[1]], [x for x in b[1] if x not in a[1]]
        if len(ta) != len(tb) or a[2] != b[2]:
            return False
        return len(ta) == 1 and ta[0][1] == tb[0][1] and unify(ta[0][0], tb[0][0], env)
    if a[0] in ("fadd", "fmul", "mul", "and", "or", "xor") and len(a) == 3:
        for x, y in ((1, 2), (2, 1)):
            e = dict(env)
            if unify(a[1], b[x], e) and unify(a[2], b[y], e):
                env.update(e)
                return True
        return False
    for x, y in zip(a[1:], b[1:]):
        if isinstance(x, tuple) and isinstance(y, tuple):
            if x and y and isinstance(x[0], str) and isinstance(y[0], str):
                if not unify(x, y, env):
                    return False
            elif x != y:
                return False
        elif x != y:
            return False
    return True


def frame_at(v):
    """The frame offset (-N) an address names, else None."""
    if v[0] == "lin" and v[1] == ((("frame",), 1),) and v[2] >> 31:
        return (1 << 32) - v[2]
    return None


def match_il(want, ours, rodata, free=False, side="ours", rodata2=None):
    """diff() of two dumps, our unnamed symbols (the dump's `sN`: a global or a parameter in memory) named by what
    the original has in their place."""
    alias, A = {}, IL(want, rodata)
    if side == "ours":                          # il2c_lift names a local by its offset
        alias.update((n, "=fr" + n[4:]) for l in ours for n in re.findall(r"(?<![\w?$@])_v_l\d+\b", l))
    for _ in range(20):
        hints = []
        ds = diff(A, IL(ours, rodata2 or rodata, alias, free, side), hints)
        new = {}
        for a, b in hints:
            env = dict(alias, **new)
            if unify(a, b, env):
                new = {k: v for k, v in env.items() if k not in alias}
        if not new:
            return ds
        alias.update(new)
    return ds


def diff(A, B, hints=None):
    """The differences of two ILs (class IL), in the order a walk of both graphs from the entry meets them:
    [(class, want text, ours text, A's position, B's position, B's line)]."""
    void = any(p["op"] == "OPRET" and not p["srcs"] for X in (A, B) for p in X.ins)   # one side returns nothing
    A.analyse(not void)
    B.analyse(not void)
    out, seen = [], set()
    hints = hints if hints is not None else []
    posA = lambda i: A.ins[i]["pos"] if i < len(A.ins) else "end"
    posB = lambda i: B.ins[i]["pos"] if i < len(B.ins) else "end"
    lnB = lambda i: B.ins[i]["line"] if i < len(B.ins) else 0
    work = [(0, 0, None, None, ())]
    while work and len(out) < 40:
        a, b, fa_, fb_, env = work.pop()
        if (a, b) in seen:
            continue
        seen.add((a, b))
        sa, va, ka, ia = A.seg(a, fa_)
        sb, vb, kb, ib = B.seg(b, fb_)
        # an empty tail (control runs off the last line) is a return
        ka, kb = ("ret" if k in ("end", "loop") else k for k in (ka, kb))
        for cls, xa, xb in (("store", sa, sb), ("value", va, vb)):
            ca, cb = collections.Counter(x for x, _ in xa), collections.Counter(x for x, _ in xb)
            oa, ob = list((ca - cb).elements()), list((cb - ca).elements())
            if oa and ob and env:
                kn = lambda x: (x[0], x[1], known(x[2], env)) if cls == "store" else known(x, env)
                for x in list(oa):
                    y = next((y for y in ob if kn(x) == kn(y)), None)
                    if y is not None:
                        oa.remove(x)
                        ob.remove(y)
            if cls == "value":                  # one join value may have several names on one side
                oa = [x for x in oa if x not in cb]
                ob = [x for x in ob if x not in ca]
            if oa or ob:
                for x in oa:
                    for y in ob:
                        if cls == "value":
                            hints.append((x, y))
                        elif x[1] == y[1]:
                            hints.append((("pair", x[0], x[2]), ("pair", y[0], y[2])))
                            if x[0] == y[0]:
                                hints.append((x[2], y[2]))
                c = cls
                if cls == "store" and not (oa and ob):
                    c = "extra" if ob else "frame" if any(frame_at(x[0]) for x in oa) else "lost"
                if cls == "value":
                    c = "copy" if all(x[0] in TRIVIAL or x[0] == "ld" and frame_at(x[2]) for x in oa + ob) else "value"
                txt = (lambda x: "[%s] = %s" % (show(x[0]), show(x[2]))) if cls == "store" else show
                fa = next((i for x, i in xa if x in oa), ia)
                fb = next((i for x, i in xb if x in ob), ib)
                out.append((c, "; ".join(txt(x) for x in oa) or "-", "; ".join(txt(x) for x in ob) or "-", posA(fa), posB(fb),
                            lnB(fb)))
        if ka != kb:
            out.append(("flow", barrier(A, ia, ka), barrier(B, ib, kb), posA(ia), posB(ib), lnB(ib)))
            continue
        here = (posA(ia), posB(ib), lnB(ib))
        if ka == "call":
            ta, tb = A.target(ia), B.target(ib)
            aa, ab = A.args(ia), B.args(ib)
            if (ta != tb or aa != ab) and (known(ta, env), [known(x, env) for x in aa]) != (
                    known(tb, env), [known(x, env) for x in ab]):
                hints.append((ta, tb))
                if len(aa) == len(ab):
                    hints.extend(zip(aa, ab))
                if ta != tb and ta[0] == tb[0] == "fn":
                    out.append(("flow", barrier(A, ia, ka), barrier(B, ib, kb)) + here)
                    continue
                out.append(("call", barrier(A, ia, ka), barrier(B, ib, kb)) + here)
            if A.succ[ia] and B.succ[ib]:
                work.append((A.succ[ia][0], B.succ[ib][0], ia, ib, env))
            elif bool(A.succ[ia]) != bool(B.succ[ib]):
                x = A.seg(A.succ[ia][0]) if A.succ[ia] else B.seg(B.succ[ib][0])
                if x[2] not in ("ret", "end"):
                    out.append(("flow", "after a call", "after a call") + here)
        elif ka == "br":
            (cca, a1, a2, wa), (ccb, b1, b2, wb) = (X.cond(i, X.ins[i]["notes"].get("cc"), *X.cmpof(i))
                                                    for X, i in ((A, ia), (B, ib)))
            ta, fa = A.succ[ia][::-1] if wa else A.succ[ia]
            tb, fb = B.succ[ib][::-1] if wb else B.succ[ib]
            same = lambda: cca == ccb and sorted((known(a1, env), known(a2, env)), key=repr) == sorted(
                (known(b1, env), known(b2, env)), key=repr) and (cca == "e" or known(a1, env) == known(b1, env))
            if (cca, a1, a2) != (ccb, b1, b2) and not same():
                out.append(("cond", barrier(A, ia, ka), barrier(B, ib, kb)) + here)
                for x, y in ((a1, b1), (a2, b2)) if cca != "e" else ((a1, b1), (a2, b2), (a1, b2), (a2, b1)):
                    hints.append((x, y))
                if cca != ccb and (a1, a2) == (b2, b1):
                    ta, fa = fa, ta
            work.append((fa, fb, None, None, env))
            eq = tuple((x, y) for x, y in ((a1, a2), (b1, b2)) if cca == ccb == "e" and y[0] == "c" and x[0] != "c")
            work.append((ta, tb, None, None, (env + eq)[-6:]))
        elif ka == "sw":
            x, y = A.src(ia, 0), B.src(ib, 0)
            full = lambda p: {v: t for lo, hi, t in p["cases"] for v in range(lo, min(hi, lo + 600) + 1) if t != p["default"]}
            ca, cb = full(A.ins[ia]), full(B.ins[ib])
            hints.append((x, y))
            if x != y or set(ca) != set(cb):
                out.append(("cond", "switch %s %s" % (show(x), sorted(ca)), "switch %s %s" % (show(y), sorted(cb))) + here)
            work.append((A.ins[ia]["default"], B.ins[ib]["default"], None, None, env))
            for v in sorted(set(ca) & set(cb), reverse=True):
                work.append((ca[v], cb[v], None, None, env))
        elif ka == "ret":
            ra = A.src(ia, 0) if ia < len(A.ins) and A.kind[ia] == "ret" and A.ins[ia]["srcs"] else None
            rb = B.src(ib, 0) if ib < len(B.ins) and B.kind[ib] == "ret" and B.ins[ib]["srcs"] else None
            if ra and rb and ra != rb and not void:
                hints.append((ra, rb))
                out.append(("ret", show(ra), show(rb)) + here)
    la, lb = A.loads - B.loads, B.loads - A.loads
    if la or lb:
        t = lambda c: "; ".join("%dx %s" % (n, show(v)) for v, n in sorted(c.items(), key=repr)[:6]) or "-"
        out.append(("loads", t(la), t(lb), "-", "-", 0))
    return out


def barrier(X, i, k):
    if k == "br":
        cc, a, b, sw = X.cond(i, X.ins[i]["notes"].get("cc"), *X.cmpof(i))
        return "if %s %s %s" % (show(a), {"e": "==", "l": "<", "b": "<u"}.get(cc, cc), show(b))
    if k == "call":
        return "%s(%s)" % (show(X.target(i)), ", ".join(show(x) for x in X.args(i)))
    if k == "ret":
        return "return"
    return k


# ------------------------------------------------------------------------------------------------------ one function

class Overlay:
    """The corpus's image with our own function's bytes at a free address, for lift2il (Lifter's `img`)."""

    def __init__(self, img):
        self.img, self.md, self.mem = img, img.md, []

    def put(self, va, data):
        self.mem.append((va, data))

    def off(self, va):
        for b, d in self.mem:
            if b <= va < b + len(d):
                return (1 << 40) + va
        return self.img.off(va)

    class _Data:
        def __init__(self, ov):
            self.ov = ov

        def __getitem__(self, s):
            if s.start >= 1 << 40:
                va, n = s.start - (1 << 40), s.stop - s.start
                for b, d in self.ov.mem:
                    if b <= va < b + len(d):
                        return bytes(d[va - b:va - b + n])
            return self.ov.img.data[s]

    @property
    def data(self):
        return self._Data(self)

    def insns(self, va, n):
        for b, d in self.mem:
            if b <= va < b + len(d):
                return list(self.md.disasm(bytes(d[va - b:va - b + n]), va))
        return self.img.insns(va, n)

    def reloc_at(self, va):
        return self.img.reloc_at(va)

    def __getattr__(self, n):
        return getattr(self.img, n)


OURS_AT, DATA_AT = 0x70000000, 0x71000000


def lift_back(img, obj, va):
    """lift2il's reading of our compiled function: (IL lines, reader of our constants)."""
    import w8_diff, w8_score, lift2il
    from coff import parse_coff
    secs, syms, names = parse_coff(obj, sizes=True)
    nm = next(n for n in syms if w8_score.undecorate(n) == "FUN_%08x" % va)
    si, off, _z = syms[nm]
    mine, _rel = w8_diff.ours_bytes(obj, va)
    sec = secs[si]
    data = bytearray(sec["data"])
    allsyms = all_symbols(obj)
    ov, dat, dataof = Overlay(img), bytearray(), {}
    mask = set()
    for v, s, t in sec["relocs"]:
        n = names.get(s, "?")
        m = VA_RE.search(n)
        add = struct.unpack_from("<I", data, v)[0]
        if n in allsyms and allsyms[n][0] == si:
            tgt = OURS_AT + allsyms[n][1] - off
        elif m:
            tgt = int(m.group(1), 16)
        else:
            if n not in dataof:
                dataof[n] = DATA_AT + len(dat)
                b = b""
                if n in allsyms and 0 <= allsyms[n][0] < len(secs):
                    b = secs[allsyms[n][0]]["data"][allsyms[n][1]:][:64]
                dat += bytes(b).ljust(64, b"\0")
            tgt = dataof[n]
        tgt = (tgt + add) & M32
        if t == 0x14:
            tgt = (tgt - (OURS_AT + v - off + 4)) & M32
        struct.pack_into("<I", data, v, tgt)
        if t != 0x14:
            mask |= {v - off + k for k in range(4)}
        else:
            mask |= {v - off + k for k in range(4)}
    ov.put(OURS_AT, bytes(data[off:]))
    if dat:
        ov.put(DATA_AT, bytes(dat))
    return lift2il.Lifter(ov, OURS_AT, len(mine), mask).run(), ov


def all_symbols(path):
    """{name: (section index, value)} of every defined symbol of an object (labels and data too)."""
    b = open(path, "rb").read()
    _m, _n, _t, symoff, nsym, _o, _c = struct.unpack_from("<HHIIIHH", b, 0)
    strtab, out, i = symoff + nsym * 18, {}, 0
    while i < nsym:
        o = symoff + i * 18
        raw = b[o:o + 8]
        val, sec, _typ, _cls, naux = struct.unpack_from("<IhHBB", b, o + 8)
        if raw[:4] == b"\0\0\0\0":
            s = strtab + struct.unpack_from("<I", raw, 4)[0]
            nm = b[s:b.index(b"\0", s)].decode("latin-1")
        else:
            nm = raw.rstrip(b"\0").decode("latin-1")
        if sec > 0:
            out[nm] = (sec - 1, val)
        i += 1 + naux
    return out


def trace(src, func, cl):
    """(IL lines at Lower's entry, the object's path, a directory to delete) of one traced compile."""
    import tempfile, c2trace, c2il, lift
    keep = tempfile.mkdtemp(prefix="liftil-")
    _i, hk, rc, out, _log = c2trace.run_trace(src, ["%x%s" % (lift.lower_va(), lift.il_spec())], cl, keep=keep, quiet=True,
                                              func=func)
    il = next((lines for _p, lines, _f in c2il.parse(_log, hk, func)), None)
    if il is None:
        raise RuntimeError("function %r not seen at Lower (rc %s)" % (func, rc))
    obj = next((os.path.join(keep, f) for f in os.listdir(keep) if f.endswith(".obj")), None)
    return il, obj, keep


def rodata_of(img):
    def read(va, n):
        o = img.off(va)
        if o is None:
            return None
        if DATA_AT <= va:
            return bytes(img.data[o:o + n])
        for s in img.pe.sections:
            b = s.VirtualAddress + img.base
            if b <= va < b + s.SizeOfRawData and not s.Characteristics & 0x80000000:
                return bytes(img.data[o:o + n])
        return None
    return read


def verdict(d_ours, d_back):
    a, b = bool(d_ours), bool(d_back)
    if a and b and not {(d[0], d[3]) for d in d_ours} & {(d[0], d[3]) for d in d_back}:
        return "mixed"
    return "same" if not b else "il" if a else "lower"


def compare(corp, row, src, flags, img):
    """One function: dict(va, verdict, ours = want / ours differences, back = want / back differences, score)."""
    import shutil, corpus as corpusmod, lift2il, lbench
    va = int(row["va"], 16)
    want = lift2il.Lifter(img, va, row["size"], corpusmod.unpack(row["mask"])).run()
    il, obj, keep = trace(src, "FUN_" + row["va"], flags.split())
    try:
        sc = lbench.score(obj, row, corp.image()) if obj else {}
        ro = rodata_of(img)
        d1 = match_il(want, il, ro)
        try:
            back, ov = lift_back(img, obj, va)
            d2, err = match_il(want, back, ro, False, "back", rodata_of(ov)), None
        except Exception as e:                  # our own code did not lift back
            d2, err = None, "%s: %s" % (type(e).__name__, str(e)[:100])
    finally:
        shutil.rmtree(keep, ignore_errors=True)
    res = dict(va=row["va"], size=row["size"], status=sc.get("status"), cls=sc.get("cls"), bdiff=sc.get("bdiff"),
               verdict=verdict(d1, d2) if d2 is not None else ("il?" if d1 else "lower?"), ours=d1, back=d2)
    if any("OPEHSTATE" in l for l in want):
        res["eh"] = True
    if any(" OPASM" in l for l in il):
        res["asm"] = True
    if err:
        res["back_error"] = err
    return res


def setup(corpus_path):
    import corpus as corpusmod, w8_emit
    corp = corpusmod.Corpus(corpus_path)
    return corp, w8_emit.Image(corp.head["image"])


def row_flags(corp, row):
    import flagfix
    va = int(row["va"], 16)
    return flagfix.fix(row["flags"], bytes(corp.image().bytes_at(va, row["size"])), va)


def report(r, full=False):
    print("%s: %d bytes, %s %s: verdict %s%s" % (r["va"], r["size"], r["status"], r["cls"] or "", r["verdict"],
                                               " (EH frame)" if r.get("eh") else ""))
    for nm, key in (("the original's IL against our IL at Lower", "ours"), ("the original's code against our code, both lifted",
                                                                           "back")):
        ds = r[key]
        if ds is None:
            print("  %s: our code does not lift back (%s)" % (nm, r.get("back_error")))
            continue
        print("  %s: %s" % (nm, "same" if not ds else "%d difference%s" % (len(ds), "s" if len(ds) > 1 else "")))
        for c, w, o, pa, _pb, ln in ds if full else ds[:3]:
            print("    %-6s at %s%s" % (c, pa, " (our line %d)" % ln if ln else ""))
            print("      original: %s" % w[:220])
            print("      ours:     %s" % o[:220])


def cmd_one(a):
    corp, img = setup(a.corpus)
    va = a.va.lower().replace("0x", "").zfill(8)
    row = next(r for r in corp.rows if r["va"] == va)
    src = a.src
    if not src and a.run:
        src = os.path.join(a.run, "src", va + ".cpp")
    if not src:
        import tempfile, w8_emit, il2c_lift, corpus as corpusmod
        w8_emit.MASKS = {int(va, 16): corpusmod.unpack(row["mask"])}
        text, _lf = il2c_lift.unit(img, int(va, 16), row["size"], corpusmod.unpack(row["mask"]), flags=row["flags"])
        src = os.path.join(tempfile.mkdtemp(prefix="liftil-"), va + ".cpp")
        with open(src, "w") as f:
            f.write(text + "\n")
    report(compare(corp, row, src, row_flags(corp, row), img), a.full)


def cmd_rows(a):
    """(a worker of batch) one JSON line per VA given on stdin."""
    corp, img = setup(a.corpus)
    byva = {r["va"]: r for r in corp.rows}
    for va in sys.stdin.read().split():
        try:
            r = compare(corp, byva[va], os.path.join(a.run, "src", va + ".cpp"), row_flags(corp, byva[va]), img)
        except (Exception, SystemExit) as e:
            r = dict(va=va, error="%s: %s" % (type(e).__name__, str(e)[:200]))
        print(json.dumps(r), flush=True)


def cmd_batch(a):
    res = [json.loads(l) for l in open(os.path.join(a.run, "results.jsonl"))]
    if a.vas:
        pick = [v.lower() for v in open(a.vas).read().split()]
    else:
        pool = sorted(x["va"] for x in res if x["status"] == a.status)
        pick = sorted(random.Random(a.seed).sample(pool, min(a.n, len(pool))))
    env = dict(os.environ, C2_BUILD=os.environ.get("C2_BUILD", "15.00.30729.1"))
    out = a.out or os.path.join(a.run, "liftil.jsonl")

    def work(vas):
        p = subprocess.run([sys.executable, os.path.abspath(__file__), "_rows", a.corpus, "--run", a.run], input=" ".join(vas),
                           capture_output=True, text=True, env=env)
        got = []
        for l in p.stdout.splitlines():
            if l.startswith("{"):
                got.append(json.loads(l))
        if len(got) < len(vas):
            sys.stderr.write(p.stderr[-500:] + "\n")
        return got
    with ThreadPoolExecutor(a.jobs) as ex:
        got = [r for g in ex.map(work, [pick[k::a.jobs] for k in range(a.jobs)]) for r in g]
    got.sort(key=lambda r: r["va"])
    with open(out, "w") as f:
        for r in got:
            f.write(json.dumps(r) + "\n")
    cmd_show(argparse.Namespace(file=out))
    print("wrote", out)


# c2 15.00.30729.1: the calls skipped (address, the bytes there, the bytes instead)
NOOPT = ((0x51097976, "e8056d0000", "9090909090"),      # GoptOptimizeLoop
         (0x5109748a, "e8e1e20300", "33c0909090"),      # LurWorthIt: no unrolling
         (0x51097aa5, "e896680000", "9090909090"),      # GoptOptimizeBlock, sweep 2 (CSE)
         (0x51097735, "e8066c0000", "9090909090"))      # GoptOptimizeBlock, sweep 1 (copy propagation, folding)


def noopt_toolchain():
    """A private copy of the 15.00.30729.1 toolchain whose c2.dll skips NOOPT (made once; never shipped)."""
    import shutil, pefile
    src = os.path.join(ROOT, "work", "toolchain", "c2-15.00.30729.1")
    dst = os.path.join(ROOT, "work", "liftil-noopt")
    if os.path.exists(os.path.join(dst, "VC", "Bin", "ok")):
        return dst
    if not os.path.isdir(os.path.join(dst, "VC", "Bin")):
        os.makedirs(os.path.join(dst, "VC"), exist_ok=True)
        shutil.copytree(os.path.join(src, "VC", "Bin"), os.path.join(dst, "VC", "Bin"),
                        ignore=shutil.ignore_patterns("amd64", "x86_amd64"))
        for d in (("VC", "INCLUDE"), ("VC", "LIB"), ("SDK",)):
            os.symlink(os.path.realpath(os.path.join(src, *d)), os.path.join(dst, *d))
    f = os.path.join(dst, "VC", "Bin", "c2.dll")
    pe = pefile.PE(f, fast_load=True)
    with open(f, "rb") as h:
        b = bytearray(h.read())
    for va, old, new in NOOPT:
        o = pe.get_offset_from_rva(va - pe.OPTIONAL_HEADER.ImageBase)
        if bytes(b[o:o + 5]).hex() != old:
            sys.exit("liftil noopt: %s is not c2 15.00.30729.1 (%x)" % (f, va))
        b[o:o + 5] = bytes.fromhex(new)
    pe.close()
    os.chmod(f, 0o644)
    with open(f, "wb") as h:
        h.write(b)
    with open(os.path.join(dst, "VC", "Bin", "ok"), "w") as h:
        h.write("liftil noopt\n")
    return dst


def cmd_noopt(a):
    os.environ["VS8_ROOT"] = noopt_toolchain()          # before msvc is imported; this machine only
    os.environ["MSVC_REMOTE"] = "0"
    import shutil, tempfile
    import msvc, lbench
    corp, _img = setup(a.corpus)
    byva = {r["va"]: r for r in corp.rows}
    tmp, n = tempfile.mkdtemp(prefix="liftil-"), collections.Counter()
    vas = a.va or [x["va"] for x in (json.loads(l) for l in open(os.path.join(a.run, "results.jsonl")))
                   if x["status"] == a.status]

    def one(va):
        row, obj = byva[va], os.path.join(tmp, va + ".obj")
        src = os.path.join(a.run, "src", va + ".cpp")
        rc, _t = msvc.run("cl", ["/nologo", "/c", *row_flags(corp, row).split(), "/Z7", "/Fo" + obj, os.path.abspath(src)],
                          capture=True, timeout=300)
        sc = lbench.score(obj, row, corp.image()) if not rc and os.path.exists(obj) else dict(status="CL-ERROR")
        if os.path.exists(obj):
            os.remove(obj)
        return va, sc
    with ThreadPoolExecutor(a.jobs) as ex:
        for va, sc in ex.map(one, vas):
            n[sc["status"]] += 1
            if sc["status"] == "MATCH" or a.va:
                print("%s %s %s bdiff %s" % (va, sc["status"], sc.get("cls", ""), sc.get("bdiff", "-")), flush=True)
    shutil.rmtree(tmp, ignore_errors=True)
    print(dict(n))


def cmd_show(a):
    rs = [json.loads(l) for l in open(a.file)]
    ok = [r for r in rs if "error" not in r]
    n = len(ok)
    pc = lambda k: "%4d of %d (%.1f%%)" % (k, n, 100.0 * k / max(1, n))
    print("%d functions compared, %d failed; statuses %s" % (n, len(rs) - n, dict(collections.Counter(r["status"] for r in ok))))
    for st in sorted({r["status"] or "?" for r in ok}):
        g = [r for r in ok if (r["status"] or "?") == st]
        print("%s:" % st)
        for v, k in collections.Counter(r["verdict"] for r in g).most_common():
            print("  %-9s %s" % (v, pc(k)))
        first = collections.Counter(r["ours"][0][0] for r in g if r["ours"])
        anyc = collections.Counter(c for r in g if r["ours"] for c in {d[0] for d in r["ours"]})
        print("  want / ours, first difference: %s" % dict(first.most_common()))
        print("  want / ours, rows with one of: %s" % dict(anyc.most_common()))
        if any(r["back"] for r in g):
            print("  want / back, first difference: %s" % dict(collections.Counter(r["back"][0][0] for r in g if r["back"]).most_common()))
    for r in [r for r in rs if "error" in r][:8]:
        print("  error %s %s" % (r["va"], r["error"][:120]))


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    o = sub.add_parser("one")
    o.add_argument("corpus")
    o.add_argument("va")
    o.add_argument("--run")
    o.add_argument("--src")
    o.add_argument("--full", action="store_true")
    w = sub.add_parser("_rows")
    w.add_argument("corpus")
    w.add_argument("--run", required=True)
    b = sub.add_parser("batch")
    b.add_argument("corpus")
    b.add_argument("--run", required=True)
    b.add_argument("--n", type=int, default=200)
    b.add_argument("--seed", type=int, default=1)
    b.add_argument("--status", default="DIFF")
    b.add_argument("--vas")
    b.add_argument("--jobs", type=int, default=2)
    b.add_argument("--out")
    n = sub.add_parser("noopt")
    n.add_argument("corpus")
    n.add_argument("va", nargs="*", help="none: every row of the run with --status")
    n.add_argument("--status", default="DIFF")
    n.add_argument("--jobs", type=int, default=2)
    n.add_argument("--run", required=True)
    s = sub.add_parser("show")
    s.add_argument("file")
    a = ap.parse_args()
    {"one": cmd_one, "_rows": cmd_rows, "batch": cmd_batch, "show": cmd_show, "noopt": cmd_noopt}[a.cmd](a)


if __name__ == "__main__":
    os.environ.setdefault("C2_BUILD", "15.00.30729.1")
    main()
