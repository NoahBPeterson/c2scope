"""Spill slots of an /O2 function back to the variables they held (il2c_lift._unit).

cl keeps a variable in a register where it can and in a frame slot (or in a parameter's home, once the parameter is
dead) where it cannot, and copies between the two. Lifted as they stand the two are two C variables assigned to each
other, so the copies that were one variable's reload stay: c2 does not propagate a copy through a join. run(il, lf):

1. each frame slot or parameter home that only plain dword loads and stores touch (its address not taken, no object
   whose address is taken below it) is split into webs, each a temporary of its own; the web that holds the
   parameter's incoming value stays the parameter;
2. a web and a register's variable that one copy joins become one variable when their lifetimes do not interfere.

Of 419 benchmark lifts, 46 had a variable defined both by a slot's reload and otherwise, 73 one by a parameter's.
"""
import collections
import textre as re

from reloads import _blocks, _split

VAR = re.compile(r"(?<![\w?@])(t\d+|_l\d+|_a\d+):([0-9a-f]{4})")


def _io(l):
    """(defs, uses, partial) of an `I` line: variable names written, read; a narrow write reads the rest."""
    _a, op, d, s, _n = _split(l)
    defs, uses = [], [m.group(1) for m in VAR.finditer(s)]
    for m in VAR.finditer(d):
        if "[" in d and d.rfind("[", 0, m.start()) > d.rfind("]", 0, m.start()):
            uses.append(m.group(1))                # an address register of a store
        else:
            defs.append(m.group(1))
            if m.group(2) not in ("1004", "2004", "5004", "4004", "e004", "1008", "2008", "5008", "4008", "e008",
                                  "e016", "9000"):
                uses.append(m.group(1))
    return defs, uses


def _liveness(il, bl, succ):
    use, kill = [], []
    for a, e in bl:
        u, k = set(), set()
        for q in range(a, e):
            if il[q].startswith("I "):
                d, s = _io(il[q])
                u |= set(s) - k
                k |= set(d)
        use.append(u)
        kill.append(k)
    out = [set() for _ in bl]
    inn = [set() for _ in bl]
    ch = True
    while ch:
        ch = False
        for b in range(len(bl) - 1, -1, -1):
            o = set().union(*[inn[s] for s in succ[b]]) if succ[b] else set()
            i = use[b] | (o - kill[b])
            if o != out[b] or i != inn[b]:
                out[b], inn[b], ch = o, i, True
    return out


def _webs(il, bl, succ, names):
    """(line, "d" / "u", name) -> web representative, for the slots `names`; an entry definition is ("entry", name)."""
    parent = {}

    def find(x):
        while parent.setdefault(x, x) != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    preds = collections.defaultdict(list)
    for b, ss in enumerate(succ):
        for s in ss:
            preds[s].append(b)
    gen = []
    for a, e in bl:
        g = {}
        for q in range(a, e):
            if il[q].startswith("I "):
                for x in _io(il[q])[0]:
                    if x in names:
                        g[x] = {(q, x)}
        gen.append(g)
    entry = {x: {("entry", x)} for x in names}
    OUT = [None] * len(bl)
    IN = [None] * len(bl)
    ch = True
    while ch:
        ch = False
        for b in range(len(bl)):
            i = {x: set(v) for x, v in entry.items()} if b == 0 else {}
            for p in preds[b]:
                for x, v in (OUT[p] or {}).items():
                    i.setdefault(x, set()).update(v)
            o = dict(i)
            o.update(gen[b])
            if i != IN[b] or o != OUT[b]:
                IN[b], OUT[b], ch = i, o, True
    at = {}
    for b, (a, e) in enumerate(bl):
        cur = {x: set(v) for x, v in IN[b].items()}
        for q in range(a, e):
            if not il[q].startswith("I "):
                continue
            d, u = _io(il[q])
            for x in u:
                if x in names:
                    ds = sorted(cur.get(x) or {("entry", x)}, key=str)
                    for y in ds[1:]:
                        parent[find(y)] = find(ds[0])
                    at[q, "u", x] = ds[0]
            for x in d:
                if x in names:
                    cur[x] = {(q, x)}
                    at[q, "d", x] = (q, x)
    return {k: find(v) for k, v in at.items()}, find


def _sub(l, fd, fu):
    """The line with its defined / read variables renamed."""
    head, _, rest = l.partition("|")
    body, sep, notes = rest.partition(" ; ")
    d, arrow, s = body.partition("<-")
    out = []
    pos = 0
    for m in VAR.finditer(d):
        mem = "[" in d and d.rfind("[", 0, m.start()) > d.rfind("]", 0, m.start())
        out.append(d[pos:m.start()] + (fu if mem else fd)(m.group(1)) + ":" + m.group(2))
        pos = m.end()
    d2 = "".join(out) + d[pos:]
    s2 = VAR.sub(lambda m: fu(m.group(1)) + ":" + m.group(2), s)
    return head + "|" + d2 + arrow + s2 + sep + notes


FLOAT, INT = {"5004", "4004", "e004"}, {"1004", "2004"}


def homes(il, lf):
    """A dead parameter's home that then holds another variable (cl puts its locals there: `fstp [esp+4]` after the last
    read of an int or pointer parameter), apart from the parameter: each web of the slot other than the incoming
    value's, all of it float or all of it dword, is a temporary. Read as one variable the parameter was a float or had
    its address taken. 52 of 486 benchmark lifts have such a slot (2026-12-10)."""
    ok, taken = collections.defaultdict(set), set()
    for l in il:
        if not l.startswith("I "):
            continue
        for m in VAR.finditer(l.partition("|")[2].partition(" ; ")[0]):
            if m.group(1)[:2] == "_a":
                ok[m.group(1)].add(m.group(2))
        if "s0=&" in l:
            taken |= set(int(x) for x in re.findall(r"<- _a(\d+):", l))
    ag = getattr(lf, "aggregates", set())
    wide = {int(x[2:]) for x in ok if any(t.endswith("8") or t.endswith("16") for t in ok[x])}
    names = {x for x, t in ok.items() if t & FLOAT and t <= FLOAT | INT | {"2001", "1001", "2002", "1002"} and
             not any(n <= int(x[2:]) for n in taken) and int(x[2:]) % 4 == 0 and
             not any(o <= int(x[2:]) < o + max(c, 4) for o, c in ag) and
             not {int(x[2:]), int(x[2:]) - 4} & wide}
    if not names:
        return il, 0
    bl, succ = _blocks(il)
    at, find = _webs(il, bl, succ, names)
    types = collections.defaultdict(set)
    for (q, _k, x), w in at.items():
        types[x, w] |= set(re.findall(r"(?<!\w)%s:(\w+)" % x, il[q]))
    ren = {}
    for (x, w), t in types.items():
        if w != find(("entry", x)) and (t <= FLOAT or t <= INT):
            ren[w] = lf.temp(sorted(t)[0]).rsplit(":", 1)[0]
    if not ren:
        return il, 0
    for x in {x for x, w in types if w in ren}:        # the parameter's type is its own web's
        t = types.get((x, find(("entry", x)))) or {"1004"}
        if not t & FLOAT:
            lf.arg_types[int(x[2:])] = "1004"
        elif t <= FLOAT:
            lf.arg_types[int(x[2:])] = "5004"
    out = []
    for q, l in enumerate(il):
        if l.startswith("I "):
            l = _sub(l, lambda x: ren.get(at.get((q, "d", x)), x), lambda x: ren.get(at.get((q, "u", x)), x))
        out.append(l)
    return out, len(ren)


def same(il, lf):
    """A register that is loaded with one value from more than one place (a parameter's home or `this`'s spill slot, read
    again at a loop's head: `jmp L; H: mov esi, [esp+8]; L: ..; jl H`) holds that value all along: it is the value's own
    variable. Read as a variable of its own, the loop's head was no head (the jump goes past the reload). A register all
    of whose writes copy one unchanging value (a parameter nothing else writes, a value computed once and in no loop) is
    replaced by it; only one written in two places or more, the rest are the emitter's. Of 4,909 benchmark functions 240
    have a loop entered past loads (2026-12-10)."""
    var = re.compile(r"(?<![\w?@])(t\d+|_a\d+|_this):([0-9a-f]{4})")
    copy = re.compile(r"^I \S+ OPASSIGN \S+ \S+ \| (t\d+|_a\d+|_this):1004 <- (t\d+|_a\d+|_this):1004\s*$")
    defs, taken = collections.defaultdict(list), set()
    labels = {"L" + l.split()[1]: q for q, l in enumerate(il) if l.startswith("L ")}
    loops = []                                         # (first, last) line of each backward jump's range
    for q, l in enumerate(il):
        if not l.startswith("I "):
            continue
        head, _, rest = l.partition("|")
        body, _, notes = rest.partition(" ; ")
        d = body.partition("<-")[0]
        for m in var.finditer(d):
            if not ("[" in d and d.rfind("[", 0, m.start()) > d.rfind("]", 0, m.start())):
                defs[m.group(1)].append(q)
        if "s0=&" in notes:
            taken |= set(m.group(1) for m in var.finditer(body.partition("<-")[2]))
        for x in re.findall(r"\bL[0-9a-f]+\b", notes):
            if labels.get(x, q) < q:
                loops.append((labels[x], q))
        if " OPASM" in head or " OPEH" in head:
            return il, 0
    if any(x[:2] == "_a" for x in taken):
        taken |= {x for x in list(defs) + ["_a%d" % k for k in range(4, 200, 4)] if x[:2] == "_a"}
    names = {m.group(1) for l in il if l.startswith("I ") for m in var.finditer(l)}
    TOP = None
    val = {x: TOP for x in names}

    def meet(x):
        got = {x} if x[0] == "_" else set()            # a parameter's incoming value
        for q in defs[x]:
            m = copy.match(il[q])
            if m:
                got.add(val[m.group(2)])
            elif x[0] == "t" and len(defs[x]) == 1 and not any(a <= q <= b for a, b in loops):
                got.add(x)                             # computed once
            else:
                got.add("!" + x)
        got.discard(TOP)
        if not got:
            return TOP
        if len(got) == 1 and next(iter(got))[0] != "!" and x not in taken:
            return next(iter(got))
        return "!" + x
    ch = True
    while ch:
        ch = False
        for x in sorted(names):
            v = meet(x)
            if v != val[x] and not (val[x] or "")[:1] == "!":
                val[x], ch = v, True
    ren = {x: v for x, v in val.items() if v and v[0] != "!" and v != x and len(defs[x]) > 1}
    kept = {x for x, v in val.items() if v == x and x[0] == "_" and defs[x]}       # `this` written with itself
    if not ren and not kept:
        return il, 0
    # (what copied it on the way, `t13 = this; .. this = t13`, stays a copy)
    out = []
    for l in il:
        if l.startswith("I "):
            m = copy.match(l)
            if m and (m.group(1) in ren or m.group(1) in kept):
                continue
            head, bar, rest = l.partition("|")
            body, sep, notes = rest.partition(" ; ")
            body = var.sub(lambda m: ren.get(m.group(1), m.group(1)) + ":" + m.group(2), body)
            l = head + bar + body + sep + notes
        out.append(l)
    return out, len(ren) + len(kept)


def run(il, lf):
    il = list(il)
    if getattr(lf, "eh", None) or any(" OPASM" in l or " OPEH" in l for l in il):
        return il, 0
    ok, taken = collections.defaultdict(set), set()
    for l in il:
        if not l.startswith("I "):
            continue
        for m in VAR.finditer(l.partition("|")[2].partition(" ; ")[0]):
            if m.group(1)[0] == "_":
                ok[m.group(1)].add(m.group(2))
        if "s0=&" in l:
            m = re.search(r"<- (_[al]\d+):", l)
            if m:
                taken.add(m.group(1))
    ag = getattr(lf, "aggregates", set())

    def obj(x):                                        # inside an object whose address is taken, or a block copy's
        n = int(x[2:])
        if any(t[:2] == x[:2] and ((n <= int(t[2:])) if x[1] == "l" else (n >= int(t[2:]))) for t in taken):
            return True
        off = -n if x[1] == "l" else n
        return any(o <= off < o + max(c, 4) for o, c in ag)
    wide = {int(x[2:]) for x in ok if x[1] == "l" and not ok[x] <= {"1004", "2004"}}
    names = {x for x, t in ok.items() if t <= {"1004", "2004"} and not obj(x) and (x[1] != "l" or (
        int(x[2:]) % 4 == 0 and not any(abs(int(x[2:]) - w) < 8 for w in wide)))}
    if not names:
        return il, 0
    bl, succ = _blocks(il)
    at, find = _webs(il, bl, succ, names)
    ren = {}                                           # web -> its new name
    for x in names:
        ren[find(("entry", x))] = x if x[1] == "a" else None
    for w in sorted(set(at.values()), key=lambda w: (w[0] != "entry", w)):     # (in the order of the code)
        if ren.get(w) is None:
            ren[w] = lf.temp().rsplit(":", 1)[0]
    news = {v for v in ren.values() if v and v[0] == "t"}
    out = []
    for q, l in enumerate(il):
        if l.startswith("I "):
            l = _sub(l, lambda x: ren[at[q, "d", x]] if (q, "d", x) in at else x,
                     lambda x: ren[at[q, "u", x]] if (q, "u", x) in at else x)
        out.append(l)
    il = out
    # coalesce: copies between a slot's web (or a parameter) and a register's variable
    params = {x for x in names if x[1] == "a"}
    copies = []
    for q, l in enumerate(il):
        m = re.match(r"^I \S+ OPASSIGN \S+ \S+ \| (t\d+|_a\d+):1004 <- (t\d+|_a\d+):1004\s*$", l)
        if m and ({m.group(1), m.group(2)} & (news | params)) and m.group(1) != m.group(2):
            copies.append((m.group(1), m.group(2)))
    if not copies:
        return il, len(news)
    live = _liveness(il, bl, succ)
    types = collections.defaultdict(set)
    inter = collections.defaultdict(set)
    ent = {x for x in params}
    for b, (a, e) in enumerate(bl):
        cur = set(live[b])
        for q in range(e - 1, a - 1, -1):
            l = il[q]
            if not l.startswith("I "):
                continue
            for m in VAR.finditer(l.partition("|")[2].partition(" ; ")[0]):
                types[m.group(1)].add(m.group(2))
            d, u = _io(l)
            m = re.match(r"^I \S+ OPASSIGN \S+ \S+ \| (\w+):1004 <- (\w+):1004\s*$", l)
            src = m.group(2) if m else None
            for x in d:
                for y in cur:
                    if y != x and y != src:
                        inter[x].add(y)
                        inter[y].add(x)
            cur -= set(d)
            cur |= set(u)
        if b == 0:                                     # live in from the entry: the parameters
            for x in sorted(ent & cur):
                for y in cur:
                    if y != x:
                        inter[x].add(y)
                        inter[y].add(x)
    cls = {}
    called = {m.group(1) for l in il if " OPCALL " in l for m in [re.search(r"<- (\w+):", l)] if m}

    def root(x):
        while cls.get(x, x) != x:
            x = cls[x]
        return x
    group = collections.defaultdict(set)
    assigned = set()
    n = 0
    for x, y in copies:
        rx, ry = root(x), root(y)
        if rx == ry:
            continue
        gx, gy = group[rx] | {rx}, group[ry] | {ry}
        if any(inter[p] & gy for p in gx):
            continue
        if any(v[0] == "t" and not types[v] <= {"1004", "2004", "2001", "1001", "2002", "1002"} for v in gx | gy):
            continue
        if sum(1 for v in gx | gy if v[0] == "_") > 1:
            continue                                   # two parameters
        if any(v in getattr(lf, "entry_webs", ()) for v in gx | gy):
            continue
        # the parameter's name wins (a parameter that is assigned becomes a variable: below)
        keep, drop = (ry, rx) if ry[0] == "_" else (rx, ry)
        g = gx | gy
        if keep[0] == "_" and any(v in called for v in g):
            continue                                   # a function pointer stays a variable
        if keep[0] == "_":
            wr = any(d in g and not (re.match(r"^I \S+ OPASSIGN \S+ \S+ \| (\w+):1004 <- (\w+):1004\s*$", l) and
                                     re.search(r"<- (\w+):", l).group(1) in g)
                     for l in il if l.startswith("I ") for d in _io(l)[0])
            if wr:                                     # a parameter that changes: a variable that starts as it
                assigned.add(keep)
        cls[drop] = keep
        group[keep] |= group[drop] | {drop}
        n += 1
    out = []
    first = next((l.split()[1] for l in il if l.startswith("I ")), "0")
    for p in sorted(x for x in assigned if x not in cls):
        cls[p] = lf.temp().rsplit(":", 1)[0]
        out.append("I %s OPASSIGN 0 0 | %s:1004 <- %s:1004" % (first, cls[p], p))
    for l in il:
        if l.startswith("I "):
            l = _sub(l, root, root)
            m = re.match(r"^I \S+ OPASSIGN \S+ \S+ \| (\w+):1004 <- (\w+):1004\s*$", l)
            if m and m.group(1) == m.group(2):
                continue
        out.append(l)
    return out, len(news) + n
