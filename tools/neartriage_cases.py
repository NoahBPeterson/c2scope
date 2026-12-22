"""neartriage --by-case: a switch function cut into one row per switch case, both sides alike, and each row triaged.
Doc: docs/c2/neartriage.md "By case". Asked for by the MSVC-2012-Decomp project, after its own one-off for one function.

The compiler places the cases (and a profile the halves of each) in any order, so one alignment of the whole function
pairs little. Here each side is read as control flow: the switches (jumptables.uses), the tables' contents, and from
each case's address its blocks in walk order, with unconditional jumps followed, alignment pads dropped and every jcc
written in one polarity (its arms exchanged with it). What is left of the block order is a jump to another block. Cases
are paired by switch value. Code most cases reach (more than two thirds of a switch's targets: what follows the switch,
the loop around it) belongs to no case; it and everything else is the row `outside`.
"""
import collections, re, seqmatch
import jumptables, tsweep

POLARITY = dict(jne="je", jge="jl", jg="jle", jae="jb", ja="jbe", jns="js", jnp="jp", jno="jo")
OUTSIDE = 0xffffff0         # a jump out of the row (what read_obj writes for a tail jump)


class Switch:
    """One switch of one side: `row` its indirect jump, `cases` {value: target row}, `default` target row or None."""

    def __init__(self, use, cases, default):
        self.use, self.row, self.cases, self.default = use, use.row, cases, default
        self.heads = set(cases.values()) | ({default} if default is not None else set())
        self.join, self.entries = set(), []

    def head(self, v):
        return self.cases.get(v, self.default)


class Code:
    """One side as control flow over the rows of a tsweep reader's result."""

    def __init__(self, lst, read=None):
        self.lst, self.dec, self.addrs = lst, lst.decoded, lst.addrs
        self.at = {}
        for k, a in enumerate(self.addrs):
            self.at.setdefault(a, k)
        rows = [(a, d[0], d[1]) for a, d in zip(self.addrs, self.dec)]
        self.pad = [tsweep._key(d[:2]) == ("npad", ()) for d in self.dec]
        self.switches, self.missing, self.outside = [], [], []
        for u in jumptables.uses(rows, tsweep.X64, lst.tabref):
            jt, bt = dict(lst.jt), dict(lst.bt)
            if read:
                self.fill(u, read, jt, bt)
            c = jumptables.cases(u, jt, bt)
            c = c and {v: self.at.get(t) for v, t in c.items()}
            if c and None in c.values():
                self.outside.append(self.addrs[u.row])
                continue
            if not c:
                self.missing.append(self.addrs[u.row])
                continue
            d = self.at.get(u.default)
            self.switches.append(Switch(u, {v: self.thread(t) for v, t in c.items()}, d if d is None else self.thread(d)))
        self.table = {s.row: s for s in self.switches}
        for s in self.switches:
            self.find_join(s)
        self.used = set()

    def fill(self, u, read, jt, bt):
        """The tables of u from an image: read(address, size) -> bytes."""
        n, i, top = u.n or jumptables.MAX_CASES, u.first, -1
        while i < u.first + n:
            q = i
            if u.bt is not None:
                b = read(u.bt + i, 1)
                if not b:
                    return
                q = bt[u.bt + i] = b[0]
            a = u.jt + 4 * q
            t = (u.base or 0) + int.from_bytes(read(a, 4), "little")
            if t not in self.at:
                if u.n is None:                         # no bounds check: the table ends here
                    bt.pop(u.bt + i, None) if u.bt is not None else None
                    jt.pop(a, None)
                    return
                return
            jt[a], top = t, max(top, q)
            i += 1

    def next(self, k):
        """The row execution falls into behind row k, or None."""
        return k + 1 if k + 1 < len(self.dec) and not jumptables.ends(self.dec[k][0]) and \
            0 < self.addrs[k + 1] - self.addrs[k] <= 32 else None

    def target(self, k):
        mn, ops = self.dec[k][:2]
        t = jumptables.number(ops) if jumptables.is_jump(mn) else None
        return self.at.get(t)

    def thread(self, k):
        """Row k with pads and unconditional jumps followed."""
        for _ in range(64):
            if k is None:
                return None
            t = self.target(k) if self.dec[k][0] == "jmp" else None
            if t is not None:
                k = t
            elif self.pad[k] and self.next(k) is not None:
                k += 1
            else:
                break
        return k

    def succ(self, k):
        if k in self.table:
            return sorted(self.table[k].heads)
        out = [self.target(k), self.next(k)]
        return [t for t in out if t is not None]

    def reach(self, start, cut):
        seen, todo = set(), [start]
        while todo:
            k = todo.pop()
            if k in seen:
                continue
            seen.add(k)
            if k != cut:
                todo += self.succ(k)
        return seen

    def find_join(self, s):
        """s.join: the rows more than two thirds of the switch's targets reach without another turn through it;
        s.entries: where the cases enter them, in the order of the switch values."""
        n = collections.Counter(k for h in s.heads for k in self.reach(h, s.row))
        s.join = {k for k, c in n.items() if c >= 2 and 3 * c > 2 * len(s.heads)}
        seen, out = set(), []
        order = [s.cases[v] for v in sorted(s.cases)] + ([s.default] if s.default is not None else [])
        for h in order:
            todo = [h]
            while todo:
                k = self.thread(todo.pop())
                if k is None or k in seen:
                    continue
                seen.add(k)
                if k in s.join:
                    out.append(k)
                elif k != s.row:
                    todo += reversed(self.succ(k))
        s.entries = out

    def piece(self, start, stop, own, frame, base, through=False):
        """The rows walked from `start` as an Instrs of their own (addresses base, base + 8, ..), stopping at rows of
        `stop` and at the cases' heads but `own` (through: only at `stop`). .exits: the rows it left to, in order."""
        out, at, exits, todo = [], {}, [], [start]
        heads = set() if through else {h for s in self.switches for h in s.heads if h not in s.join} - {own}
        jumps = []                                              # (index in out, row it goes to)

        def leave(k):
            exits.append(k)
            out.append(("jmp", "0x%x" % OUTSIDE, False, False))
        while todo:
            k = self.thread(todo.pop())
            fell = None                                         # index of the jcc the walk came from
            while True:
                if k is None:
                    break
                if k in at:
                    if fell is not None or not out or out[-1][0] not in ("ret", "jmp"):
                        jumps.append((len(out), k))
                        out.append(("jmp", None, False, False))
                    break
                at[k] = len(out)
                if k in stop or k in heads:
                    leave(k)
                    break
                self.used.add(k)
                d = self.dec[k]
                nx = self.next(k)
                if k in self.table:
                    out.append(tuple(d[:4]))
                    todo += reversed([e for e in self.table[k].entries if e not in stop])
                    break
                t = self.target(k)
                if t is not None and d[0] != "jmp" and nx is not None:
                    mn, t, nx = d[0], self.thread(t), self.thread(nx)
                    if mn in POLARITY:
                        mn, t, nx = POLARITY[mn], nx, t
                    jumps.append((len(out), t))
                    out.append((mn, None, False, False))
                    todo.append(t)
                    fell, k = len(out) - 1, nx
                    continue
                out.append(tuple(d[:4]))
                fell, k = None, self.thread(nx)
        for i, k in jumps:
            out[i] = (out[i][0], "0x%x" % (base + 8 * at[k] if k in at else OUTSIDE), False, False)
        r = tsweep.Instrs(d[:2] for d in out)
        r.decoded, r.addrs = out, [base + 8 * i for i in range(len(out))]
        r.va0, r.relocs, r.frame_reg, r.exits = self.lst.va0, self.lst.relocs, frame, exits
        r.walked = True             # a jmp of its own is where the walk met rows it had written
        return r

    def looks(self, k, n=6):
        """What stands at row k, by mnemonics: to tell two places the rows leave to apart."""
        out = []
        while k is not None and len(out) < n:
            out.append(POLARITY.get(self.dec[k][0], self.dec[k][0]))
            k = self.thread(self.next(k))
        return out

    def unread(self):
        """Rows in no piece: code no path of the walk reaches."""
        return [k for k, d in enumerate(self.dec) if k not in self.used and not self.pad[k] and d[0] not in (
            "db", "int3") and not (d[0] == "jmp" and self.target(k) is not None)]


def pair_switches(a, b):
    """[(switch of a, switch of b)] by the overlap of their case values, the switches left over on each side."""
    score = []
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            both = len(set(x.cases) & set(y.cases))
            if both:
                score.append((-both / len(set(x.cases) | set(y.cases)), abs(i - j), i, j))
    pairs, ia, ib = [], set(), set()
    for _s, _d, i, j in sorted(score):
        if i not in ia and j not in ib:
            pairs.append((i, j))
            ia.add(i), ib.add(j)
    return [(a[i], b[j]) for i, j in sorted(pairs)], [x for i, x in enumerate(a) if i not in ia], \
        [y for j, y in enumerate(b) if j not in ib]


def spell(values, width=30):
    """`4,7-9,12` cut to width with the number of values left out."""
    runs = []
    for v in sorted(values):
        if runs and v == runs[-1][1] + 1:
            runs[-1][1] = v
        else:
            runs.append([v, v])
    text, n = "", 0
    for a, b in runs:
        t = "%d" % a if a == b else "%d-%d" % (a, b)
        if text and len(text) + len(t) + 1 > width:
            return text + ",+%d" % (len(values) - n)
        text, n = text + "," * bool(text) + t, n + b - a + 1
    return text


def rows(orig, draft, read=None):
    """([dict(name, values, orig piece, draft piece, note)], [note]) of two sides (tsweep Instrs)."""
    import neartriage as N
    va0 = orig.va0 or 0
    A, B = Code(orig, read), Code(draft)
    fr = [N.side(x, va0).frame_reg for x in (orig, draft)]
    notes = []
    for side, c in (("original", A), ("draft", B)):
        if c.missing:
            notes.append("%s: the jump table read at %s is not known%s: that switch is not cut" % (
                side, ", ".join("%#x" % x for x in c.missing[:4]),
                " (give --image EXE, or `#table ADDR T1 T2 ..` / `#btable ADDR B1 B2 ..` lines)" if side == "original" else ""))
        if c.outside:
            notes.append("%s: the switch at %s has cases outside the listing (another part of the function?): it is not cut" % (
                side, ", ".join("%#x" % x for x in c.outside[:4])))
    pairs, la, lb = pair_switches(A.switches, B.switches)
    for side, c, left in (("original", A, la), ("draft", B, lb)):
        for s in left:                                          # not a switch on the other side: its cases stay whole
            c.switches.remove(s)
            notes.append("%s: the switch at %#x (%s) has no counterpart on the other side" % (
                side, c.addrs[s.row], spell(s.cases)))
    out, empty = [], 0

    def case_of(q, e):
        """The least switch value whose case starts at row e of the side q belongs to, None at another place."""
        return min([v for v, h in q.cases.items() if h == e], default=None) if q and e not in q.join else None

    def add(name, values, k, s, m, t):
        nonlocal empty
        if s and k in s.join and m in t.join:
            empty += 1
            return
        for through in (False, True):
            pa = A.piece(k, s.join if s else (), k, fr[0], va0, through and s is not None)
            pb = B.piece(m, t.join if t else (), m, fr[1], 0, through and t is not None)
            ea, eb = [case_of(s, x) for x in pa.exits], [case_of(t, y) for y in pb.exits]
            if {x for x in ea if x is not None} == {y for y in eb if y is not None}:
                break           # else one side goes on into another case's code where the other has a copy: walk both
        note = None
        for x, y, va, vb in zip(pa.exits, pb.exits, ea, eb):
            u, w = A.looks(x), B.looks(y)
            if va != vb or va is None and seqmatch.SequenceMatcher(None, u, w, autojunk=False).ratio() < 0.5:
                note = "leaves to another place: %#x in the original, %#x in the draft" % (A.addrs[x], B.addrs[y])
                break
        out.append(dict(name=name, values=values, orig=pa, draft=pb, note=note))
    add("outside", None, 0, None, 0, None)
    for i, (s, t) in enumerate(pairs):
        pre = "switch %d " % (i + 1) if len(pairs) > 1 else ""
        groups = collections.defaultdict(list)
        for v in sorted(set(s.cases) | set(t.cases)):
            groups[s.head(v), t.head(v)].append(v)
        dflt = (s.default, t.default)
        if None not in dflt:
            groups.setdefault(dflt, [])
        for (h, g), vs in sorted(groups.items(), key=lambda x: (x[0] == dflt, x[1])):
            name = pre + ("default" if (h, g) == dflt else "case " + spell(vs))
            if h is None or g is None:
                notes.append("%s: only the %s has it" % (name, "draft" if h is None else "original"))
                continue
            add(name, vs, h, s, g, t)
    if empty:
        notes.append("%d case(s) do nothing but leave the switch on both sides: no row" % empty)
    for side, c in (("original", A), ("draft", B)):
        k = c.unread()
        if k:
            notes.append("%s: %d of %d instructions are in no row (first at %#x)" % (
                side, len(k), sum(d[0] != "db" for d in c.dec), c.addrs[k[0]]))
    return out, notes, len(pairs)


def run(orig, draft, ctx, read=None):
    """(triaged rows, notes, switches paired): neartriage's result per case."""
    import neartriage as N
    got, notes, n = rows(orig, draft, read)
    out = []
    for r in got:
        t = N.triage(r["orig"], r["draft"], ctx)
        t["name"], t["values"] = r["name"], r["values"]
        if r["note"]:
            t["detail"].append(r["note"])
            if t["class"] == "match":
                t["class"], t["components"] = "block-order", {"block-order": 1}
                t["next"] = N.next_step(t, ctx)
        out.append(t)
    return out, notes, n


def show(out, notes, verbose=False):
    import neartriage as N
    w = max([len(r["name"]) for r in out] + [8])
    print("%-*s  %-26s %6s  %11s  %s" % (w, "row", "class", "bdiff", "n", "also"))
    for r in out:
        print("%-*s  %-26s %6s  %5d/%-5d  %s" % (
            w, r["name"], r["class"] + ("/" + r["sub"] if r.get("sub") else ""), r["bdiff"], r["n"][0], r["n"][1],
            ", ".join("%s %d" % kv for kv in r["components"].items() if kv[0] != r["class"])))
        if verbose:
            for d in r["detail"]:
                print("    " + d)
    for x in notes:
        print("note: " + x)
    N.summary(out)
    seen = set()
    for c in N.ORDER:
        for r in out:
            if r["class"] == c and r.get("next") and (c, r.get("sub")) not in seen:
                seen.add((c, r.get("sub")))
                print("  %s: %s" % (c + ("/" + r["sub"] if r.get("sub") else ""), r["next"]))
