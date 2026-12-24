"""srcflow.py: control flow as the source had it, from the flow c2 left (docs/c2/lift2il.md "Source control flow").

c2 writes other jumps than the source's: it lowers a switch to a tree of compares with a jump table in it, sends a jump
past a test whose result is known, and copies a short end into each way that reaches it. Written back as they are, the
jumps need flags and wrapper loops, and go through c2's steps again from another start. This file undoes the steps:

  trees(il)     on the lifted IL: every test of one value against constants that ends in one default, whatever mix of
                compares, ranges, pivots and jump table c2 made of it, is one OPSWITCH (swtree.py takes the plain trees)
  unthread(t)   on the goto text (a rule of degoto's): `if (c) goto M; L: X; if (d) goto N; M: ..`, where every jump to
                L comes from a place that knows c is false, is `L: if (c) goto M; ..`: `if (c || !d) { .. }`
"""
import collections
import textre as re

SUB = re.compile(r"^I \S+ (sub|add) \S+ \S+ \| (t\d+):1004 <- (\w+):1004 (-?\d+):1004\s*$")
CMP = re.compile(r"^I (\S+) OPCMP \S+ \S+ \| (t\d+):9000 <- (\w+):1004 (-?\d+):1004\s*$")
BR = re.compile(r"^I (\S+) OPBRANCH \S+ \S+ \|\s+<- s0:0 (t\d+):9000 -> ; cc=(\w+) s0=(L[0-9a-f]+)\s*$")
GO = re.compile(r"^I \S+ OPGOTO .* s0=(L[0-9a-f]+)\s*$")
SW = re.compile(r"^I \S+ OPSWITCH \S+ \S+ \|\s+<- (\w+):1004 ; sw=(\S+) def=(L[0-9a-f]+)( sgn=1)?\s*$")
ALL = 2 ** 32
NEG = {"e": "ne", "l": "ge", "le": "g", "b": "ae", "be": "a"}
NEG.update({v: k for k, v in NEG.items()})


# ------------------------------------------------------------------------------------------------- sets of values

def _norm(iv):
    out = []
    for lo, hi in sorted(iv):
        if out and lo <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(hi, out[-1][1]))
        else:
            out.append((lo, hi))
    return out


def _wrap(lo, hi, off):
    """The unsigned intervals of lo .. hi with off added."""
    n = hi - lo + 1
    if n >= ALL:
        return [(0, ALL - 1)]
    lo = (lo + off) % ALL
    return [(lo, lo + n - 1)] if lo + n <= ALL else [(lo, ALL - 1), (0, lo + n - 1 - ALL)]


def _holds(cc, k, off):
    """The x (unsigned) for which x + off, compared with k, gives cc; None for a condition of another kind."""
    u, s = k % ALL, (k + 2 ** 31) % ALL - 2 ** 31
    lo, hi = -2 ** 31, 2 ** 31 - 1
    iv = {"e": (u, u), "a": (u + 1, ALL - 1), "be": (0, u), "g": (s + 1, hi), "le": (lo, s)}.get(cc)
    if cc in ("ne", "ae", "b", "ge", "l"):
        iv = {"ne": (u + 1, u + ALL - 1), "ae": (u, ALL - 1), "b": (0, u - 1), "ge": (s, hi), "l": (lo, s - 1)}[cc]
    if iv is None:
        return None
    return _norm(_wrap(iv[0], iv[1], -off)) if iv[0] <= iv[1] else []


def _and(a, b):
    return _norm([(max(x[0], y[0]), min(x[1], y[1])) for x in a for y in b if max(x[0], y[0]) <= min(x[1], y[1])])


def _size(iv):
    return sum(hi - lo + 1 for lo, hi in iv)


# ------------------------------------------------------------------------------------------------- switches

class _No(Exception):
    pass


class _Dag:
    """The tests of x that start at line n: which x each way out gets."""

    def __init__(self, out, at, refs, n, x):
        self.out, self.at, self.x, self.refs = out, at, x, refs
        self.ways, self.blocks, self.tests, self.temps = {}, {}, [], set()
        self.table = self.signed = self.unsigned = 0
        self.steps = 0
        self.root = n
        self.go(n, {x: 0}, [(0, ALL - 1)], None)

    def go(self, q, names, live, lab):
        """Control at line q (behind its label lab) with x in live."""
        self.steps += 1
        if self.steps > 400:
            raise _No()
        if not live:
            return
        out, names, mine = self.out, dict(names), []
        while q < len(out) and out[q].startswith("L "):
            q += 1
        g = q < len(out) and GO.match(out[q])
        if g and lab is not None:
            return self.jump(g.group(1), names, live)
        while True:
            m = SUB.match(out[q]) if q < len(out) else None
            if not m or m.group(3) not in names or m.group(2) == self.x:
                break
            names[m.group(2)] = names[m.group(3)] + int(m.group(4)) * (1 if m.group(1) == "add" else -1)
            mine.append(q)
            q += 1
            while q < len(out) and out[q].startswith("L ") and not self.refs["L" + out[q].split()[1]]:
                q += 1
        sw = SW.match(out[q]) if q < len(out) else None
        if sw and sw.group(1) in names:
            self.table += 1
            self.temps |= {t for t in names if t != self.x}
            self.blocks[lab] = mine + [q]
            left = live
            for c in sw.group(2).split(","):
                v, L = c.split(":")
                here = _and(live, _holds("e", int(v), names[sw.group(1)]))
                left = _and(left, _holds("ne", int(v), names[sw.group(1)]))
                self.way(L, here)
            return self.jump(sw.group(3), names, left)
        c = CMP.match(out[q]) if q < len(out) else None
        b = BR.match(out[q + 1]) if q + 1 < len(out) else None
        if not c or not b or c.group(2) != b.group(2) or c.group(3) not in names or b.group(3) not in NEG:
            if lab is None:
                raise _No()
            return self.way(lab, live)
        cc, off = b.group(3), names[c.group(3)]
        self.temps |= {t for t in names if t != self.x}
        if (c.group(1), int(c.group(4))) not in [y[:2] for y in self.tests]:
            self.tests.append((c.group(1), int(c.group(4)), cc))
        self.signed += cc in ("l", "le", "g", "ge")
        self.unsigned += cc in ("a", "ae", "b", "be")
        mine += [q, q + 1]
        yes, no = _and(live, _holds(cc, int(c.group(4)), off)), _and(live, _holds(NEG[cc], int(c.group(4)), off))
        g = q + 2 < len(out) and GO.match(out[q + 2])
        if g:
            mine.append(q + 2)
            nxt = g.group(1)
        elif q + 2 < len(out) and out[q + 2].startswith("L "):
            nxt = "L" + out[q + 2].split()[1]
        else:
            raise _No()
        self.blocks[lab] = mine
        self.jump(b.group(4), names, yes)
        self.jump(nxt, names, no)

    def jump(self, L, names, live):
        if live:
            if L not in self.at:
                raise _No()
            self.go(self.at[L], names, live, L)

    def way(self, L, live):
        if live:
            self.ways[L] = _norm(self.ways.get(L, []) + live)


def _final(out, at, L):
    """L, or where the jumps that stand at it lead."""
    for _ in range(8):
        q = at.get(L)
        while q is not None and q + 1 < len(out) and out[q].startswith("L "):
            q += 1
        g = GO.match(out[q]) if q is not None else None
        if not g:
            return L
        L = g.group(1)
    return L


def _is_switch(d, dflt):
    """Is the tests' shape one c2 gives a switch and not an if chain? A jump table with compares of the same value
    around it, a pivot (one cmp with two jumps, jg and je), or ranges and single values, three groups or more."""
    vals = [iv for L, ivs in d.ways.items() if L != dflt for iv in ivs]
    ineq = d.signed + d.unsigned
    if d.table:
        return ineq > 0 or len(d.tests) > 1
    return ineq > 0 and len(vals) >= 3 and len(d.tests) >= 3


def _refs(out):
    return collections.Counter(L for l in out if l.startswith("I ") for L in re.findall(r"\bL[0-9a-f]+\b", l.partition(" ; ")[2]))


def _behind(out, q):
    """The line that runs on into the label at line q, or None (a jump, a return or a switch stands before it)."""
    while q >= 0 and not out[q].startswith("I "):
        q -= 1
    return None if q < 0 or re.match(r"I \S+ (?:OPGOTO|OPSWITCH|OPRET)\b", out[q]) else q


def _stack(out, q):
    """The labels that stand together with the one at line q."""
    a = b = q
    while a and out[a - 1].startswith("L "):
        a -= 1
    while b + 1 < len(out) and out[b + 1].startswith("L "):
        b += 1
    return ["L" + l.split()[1] for l in out[a:b + 1]]


def trees(il, lf=None):
    out = list(il)
    n = 0
    while n < len(out):
        m = SUB.match(out[n])
        c = CMP.match(out[n])
        if not c and not m:
            n += 1
            continue
        got = _one(out, n, (c or m).group(3))
        if got is None:
            n += 1
            continue
        out = got
    return out


def _one(out, n, x):
    at = {"L" + l.split()[1]: q for q, l in enumerate(out) if l.startswith("L ")}
    refs = _refs(out)
    try:
        d = _Dag(out, at, refs, n, x)
    except _No:
        return None
    if None not in d.blocks or not d.ways:
        return None
    ways = {}
    for L, iv in d.ways.items():
        L = _final(out, at, L)
        refs[L] += 1                              # (the switch written below goes there)
        ways[L] = _norm(ways.get(L, []) + iv)
    d.ways = ways
    dflt = max(ways, key=lambda L: _size(ways[L]))
    if len(ways) < 2 or any(_size(iv) > 256 for L, iv in ways.items() if L != dflt) or \
            sum(_size(iv) for L, iv in ways.items() if L != dflt) > 512 or not _is_switch(d, dflt):
        return None
    # the root's own subs stay in front of the switch when something else reads them; nobody reads an inner test's
    drop = set(d.blocks[None])
    inner = {L: ls for L, ls in d.blocks.items() if L is not None}
    for q in list(drop):
        refs.subtract(re.findall(r"\bL[0-9a-f]+\b", out[q].partition(" ; ")[2]))
    more = True
    while more:                                   # a test that others still jump to stays (for them)
        more = False
        for L, ls in list(inner.items()):
            if all(refs[M] <= 0 for M in _stack(out, at[L])) and _behind(out, at[L]) in drop | {None}:
                new = set(ls) - drop              # (two labels of one place share their lines)
                drop |= new
                for q in new:
                    refs.subtract(re.findall(r"\bL[0-9a-f]+\b", out[q].partition(" ; ")[2]))
                del inner[L]
                more = True
    lines = lambda t: [q for q, l in enumerate(out) if l.startswith("I ") and re.search(r"(?<!\w)%s:" % t, l.partition("<-")[2])]
    keep = []
    for q in sorted(drop):
        m = SUB.match(out[q])
        if m and any(k not in drop for k in lines(m.group(2))):
            if q not in d.blocks[None]:
                return None
            keep.append(q)
    cases = sorted((v - ALL if v >= 2 ** 31 else v, L) for L, iv in ways.items() if L != dflt for lo, hi in iv
                   for v in range(lo, hi + 1))
    sw = "I %s OPSWITCH 0 0 | <- %s:1004 ; sw=%s def=%s%s" % (
        out[n].split()[1], x, ",".join("%d:%s" % c for c in cases), dflt, " sgn=1" if d.signed and not d.unsigned else "")
    last = max(d.blocks[None])
    res = []
    for q, l in enumerate(out):
        if q not in drop or q in keep:
            res.append(l)
        if q == last:
            res.append(sw)
    return res


# ------------------------------------------------------------------------------------------------- threaded tests

_TEST = re.compile(r"^(t\d+|a\d+) (==|!=|<=|>=|<|>) ((?:\((?:un)?(?:signed )?\w+\))*)\(?(-?\d+)\)?$")
_FLIP = {"==": "!=", "!=": "==", "<": ">=", ">=": "<", ">": "<=", "<=": ">"}


def _test(c):
    """(variable, operator, constant's casts, constant) of a condition that only compares a variable, else None."""
    import degoto
    m = _TEST.match(degoto._strip(re.sub(r"^\((?:int|unsigned int|unsigned char|bool)\)\(?(\w+)\)?(?= [=!<>])", r"\1", c.strip())))
    return m.groups() if m else None


def _sets(n, v):
    """Does statement n (or one inside it) give v a value?"""
    from degoto import walk_nodes
    w = re.compile(r"(?<![\w.>])%s (?:[-+*/|&^]|<<|>>)?= |(?:\+\+|--)%s\b|\b%s(?:\+\+|--)" % (v, v, v))
    return any(w.search((x.text or "") + " " + (x.cond or "")) for _l, _i, x, _p in walk_nodes([n]))


def _own(t, v):
    """No pointer reaches v: its address is not taken."""
    from degoto import walk_nodes
    return not any(re.search(r"&\(?%s\b" % v, (x.text or "") + (x.cond or "")) for _l, _i, x, _p in walk_nodes(t.body))


def _implies(k, c):
    """Does the test k (known true) decide c? -> True / False / None."""
    if k is None or c is None or k[0] != c[0] or k[2] != c[2]:
        return None
    if k[3] == c[3]:
        if k[1] == c[1]:
            return True
        if _FLIP[k[1]] == c[1]:
            return False
    if k[1] == "==" and "unsigned" not in c[2]:
        a, b = int(k[3]), int(c[3])
        return {"==": a == b, "!=": a != b, "<": a < b, ">": a > b, "<=": a <= b, ">=": a >= b}[c[1]]
    return None


def _known(t, lst, i, c):
    """What the ways to lst[i] say of the test c: True, False or None (they differ, or say nothing)."""
    from degoto import falls
    v = c[0]
    while True:
        for k in range(i - 1, -1, -1):
            n = lst[k]
            if n.kind == "case" or n.kind == "label" and t.refs.get(n.lab):
                return None
            if n.kind == "stmt" and _sets(n, v):
                m = re.match(r"^%s = [()\s]*(?:\((?:unsigned |signed )?\w+\)[()\s]*)*(-?\d+)\)*;$" % v, n.text)
                return _implies((v, "==", c[2], m.group(1)), c) if m else None
            if n.kind == "if":
                if not falls(n.then) and not (n.els and any(_sets(x, v) for x in n.els)):
                    r = _implies(_test(_neg(n.cond)), c)
                    if r is not None:
                        return r
                if n.els and not falls(n.els) and not any(_sets(x, v) for x in n.then):
                    r = _implies(_test(n.cond), c)
                    if r is not None:
                        return r
            if n.kind != "stmt" and _sets(n, v):
                return None
        o = t.owner[id(lst)]
        if o is None:
            return None
        node, role, plist = o
        if node.kind == "if":
            r = _implies(_test(node.cond if role == "then" else _neg(node.cond)), c)
            if r is not None:
                return r
        elif node.kind != "blk":
            return None
        lst, i = plist, next(q for q, y in enumerate(plist) if y is node)


def _neg(c):
    import degoto
    return degoto.negate(c)


def _one_goto(n):
    return n.lab if n.kind == "goto" else n.then[0].lab if n.kind == "if" and n.els is None and len(n.then) == 1 and \
        n.then[0].kind == "goto" else None


def unthread(t, opts):
    """`if (c) goto M; L: ..; M:` with every jump to L from a place where c is false: the test after the label. c2 sent
    those jumps past `if (c || d)`'s first test (they know its answer), the way that knows it true into the body."""
    from degoto import walk_nodes, gotos
    for lst, i, n, p in walk_nodes(t.body):
        M = _one_goto(n) if n.kind == "if" else None
        if not M or i + 1 >= len(lst) or lst[i + 1].kind != "label" or not t.refs.get(lst[i + 1].lab) or \
                t.labels.get(M) is not lst or t.label_at(M)[1] <= i + 1 or lst[i + 1].lab == M:
            continue
        c, L = _test(n.cond), lst[i + 1].lab
        if c is None or not _own(t, c[0]):
            continue
        if all(_known(t, l, k, c) is False for l, k, g, _p in gotos(t) if g.lab == L):
            lst[i], lst[i + 1] = lst[i + 1], lst[i]
            t.fixed = getattr(t, "fixed", 0) + 1
            t.reindex()
            return True
    return False


def retest(t, opts):
    """`v = 1; goto L;` where L stands right behind `if (v == 0) goto M;`: the jump goes in front of the test. c2 sent it
    past a test whose answer it knows (`n = size ? 2 * size : 1; p = n ? alloc(n) : 0;`)."""
    from degoto import gotos, _newlab, N, falls
    for lst, i, g, p in gotos(t):
        ll, j = t.label_at(g.lab)
        k = j
        while k and ll[k - 1].kind == "label":
            k -= 1
        n = ll[k - 1] if k else None
        if n is None or n.kind != "if" or n.els is not None or falls(n.then) or any(q[0] is n for q in p):
            continue
        c = _test(n.cond)
        if c is None or not _own(t, c[0]) or _known(t, lst, i, c) is not False:
            continue
        q = k - 1
        if q and ll[q - 1].kind == "label":
            g.lab = ll[q - 1].lab
        else:
            g.lab = _newlab(g.lab)
            ll.insert(q, N("label", lab=g.lab))
        t.reindex()
        return True
    return False


def same_test(t, opts):
    """`if (d) goto M; goto N;` where N stands right behind another `if (d) goto M;`: a jump to that one. c2 turns a loop
    round (`while (c) B; if (!d) ..`) and follows the known test into a copy of the one behind it (the heap functions of
    <algorithm>)."""
    from degoto import gotos, _newlab, N
    same = lambda a, b: a.kind == b.kind and (a.text or "") == (b.text or "") and (
        a.kind == "stmt" or _one_goto(a) is not None and _one_goto(a) == _one_goto(b) and a.cond == b.cond)
    for lst, i, g, p in gotos(t):
        ll, j = t.label_at(g.lab)
        k = 0
        while k < i and k < j and lst[i - 1 - k] is not ll[j - 1 - k] and same(lst[i - 1 - k], ll[j - 1 - k]):
            k += 1
        if not k or not any(x.kind == "if" for x in ll[j - k:j]) or lst is ll and i - k <= j <= i:
            continue
        L = _newlab(g.lab)
        ll.insert(j - k, N("label", lab=L))
        q = next(q for q, x in enumerate(lst) if x is g)
        lst[q - k:q + 1] = [N("goto", lab=L)]
        t.reindex()
        return True
    return False


def and_else(t, opts):
    """`if (a) { S; if (b) { X; goto L; } } Y; L:` is `if (a && (S, b)) { X } else { Y }`: only the way on which every test
    held skips Y, so the tests are one condition."""
    from degoto import gotos, _comma, _and
    for lst, i, g, p in gotos(t):
        if len(p) < 2 or i != len(lst) - 1:
            continue
        L = t.labels.get(g.lab)
        inner, outer = p[-1][0], p[-2][0]
        if any(x.kind != "if" or x.els is not None for x in (inner, outer)) or lst is not inner.then or \
                outer.then[-1] is not inner or t.owner[id(outer.then)][2] is not L or \
                t.label_at(g.lab)[1] < next(q for q, x in enumerate(L) if x is outer) + 2:
            continue
        c = _comma(outer.then[:-1], inner.cond)
        if c is None:
            continue
        outer.cond, outer.then = _and(outer.cond, c), inner.then
        t.reindex()
        return True
    return False


def split_exit(t, opts):
    """`if (c) { A; goto M; } X; if (d) goto N; M: B; N:` is `if (c) { A } if (c || (X, d)) { B }`: the way through A
    knows c, so c2 sent it into B."""
    from degoto import walk_nodes, gotos_in, N, falls
    for lst, i, n, p in walk_nodes(t.body):
        if n.kind != "if" or n.els is not None or len(n.then) < 2 or n.then[-1].kind != "goto":
            continue
        M = n.then[-1].lab
        if t.labels.get(M) is not lst or not falls(n.then[:-1]):
            continue
        j = t.label_at(M)[1]
        c = _test(n.cond)
        if j <= i + 1 or c is None or not _own(t, c[0]) or any(_sets(x, c[0]) for x in n.then):
            continue
        out = [g.lab for _l, _k, g, _p in gotos_in(lst[i + 1:j])]
        if not any(t.labels.get(L) is lst and t.label_at(L)[1] > j for L in out) or any(
                x.kind in ("label", "case") for x in lst[i + 1:j]):
            continue
        lst[i + 1:i + 1] = [N("if", cond=n.cond, then=[n.then.pop()], els=None)]
        t.reindex()
        return True
    return False


# ------------------------------------------------------------------------------------------------- after structuring

def own_ends(lst):
    """`case A: X; case B: return k;` is `case A: X; return k; case B: return k;`: c2 merges the cases' equal returns, so
    a case that runs into one had its own (Spore 005dbf80: 245 bytes off without it)."""
    from degoto import children, node_falls, _copies
    done = False
    for n in lst:
        for _r, sub in children(n):
            done |= own_ends(sub)
        if n.kind != "switch":
            continue
        b, k = n.body, len(n.body) - 1
        while k > 0:
            if b[k].kind == "case" and b[k - 1].kind not in ("case", "label") and node_falls(b[k - 1]):
                q = k
                while q < len(b) and b[q].kind in ("case", "label"):
                    q += 1
                e = q
                while e < len(b) and b[e].kind == "stmt":
                    e += 1
                if e < len(b) and b[e].kind in ("ret", "break") and e - q <= 3:
                    b[k:k] = _copies(b[q:e + 1])
                    done = True
            k -= 1
    return done


def back_return(t, opts):
    """A jump back to a short run that returns: the source wrote that return in both places and c2 merged the later one
    into the first (Spore 0060c0f0: `if (!a) return -1; if (b) return -1; return p - q;`)."""
    from degoto import gotos, _tail, _copies
    for lst, i, g, p in gotos(t):
        ll, j = t.label_at(g.lab)
        if t.order[id(ll[j])] > t.order[id(g)]:
            continue
        run = _tail(t, ll, j, opts.get("tail", 4) or 4)
        if run is not None:
            lst[i:i + 1] = _copies(run)
            t.restored = True
            t.reindex()
            return True
    return False


# ------------------------------------------------------------------------------------------------- one store, one return

_CAST = re.compile(r"\((?:(?:un)?signed )?(?:int|short|char|float|double|bool|__int64)\)")
_STORE = re.compile(r"^(\*\([\w ]+\*\)\(.+\)) = ([^=].*);$")


def _name(e):
    """The one name an expression is under casts and parentheses, or None."""
    e = _CAST.sub("", e).replace("(", "").replace(")", "").strip()
    return e if re.match(r"^\w+$", e) else None


def _own_return(lst, M):
    """(index of `M = v`, v) when lst ends in `M = v; r = v; return r;`: the return reads M back, and c2 knew its value."""
    if len(lst) < 2 or lst[-1].kind != "ret":
        return None
    r, k = _name(lst[-1].text[len("return"):].rstrip(";")), len(lst) - 2
    m = re.match(r"^(\w+) = (.*);$", lst[k].text or "") if lst[k].kind == "stmt" else None
    if r and m and m.group(1) == r and k:
        r, k = _name(m.group(2)), k - 1
    m = _STORE.match(lst[k].text or "") if lst[k].kind == "stmt" else None
    return (k, r) if r and m and m.group(1) == M and _name(m.group(2)) == r else None


def one_store(text):
    """`if (c) { if (a) { M = x; return x; } .. M = w; } return M;` is `if (c) { if (a) w = x; else { .. } M = w; } return
    M;`: every way stores to M and returns what it reads there. c2 copied the short end (the store and the return) into
    the arms and used the stored value for the load (Spore 008ceb70). The text with that undone, or None."""
    import degoto
    from degoto import N, walk_nodes
    lines, changed = text.split("\n"), False
    for _s, a, b in reversed(degoto._bodies(lines)):
        decl, rest = degoto._decls_split(lines[a:b])
        try:
            lst = degoto.parse(rest)
        except degoto.Fail:
            continue
        if any(n.kind in ("goto", "label", "swgoto") for _l, _i, n, _p in walk_nodes(lst)):
            continue
        k = len(lst) - 1
        if k < 1 or lst[k].kind != "ret":
            continue
        e = lst[k].text[len("return"):].rstrip(";")
        m = re.match(r"^(\w+) = (.*);$", lst[k - 1].text or "") if lst[k - 1].kind == "stmt" else None
        if m and m.group(1) == _name(e):
            e, k = m.group(2), k - 1
        load, e = lst[k], e.replace("volatile ", "")     # (read again after a store: with the arms' stores back, plainly)
        n = lst[k - 1] if k else None
        if n is None or n.kind != "if" or n.els or not n.then or n.then[-1].kind != "stmt":
            continue
        m = _STORE.match(n.then[-1].text)
        w = _name(m.group(2)) if m else None
        if not w or m.group(1) not in e or _CAST.sub("", e.replace(m.group(1), "")).strip("() "):
            continue
        M, body = m.group(1), n.then[:-1]
        inside = "\n".join((x.text or "") + ";" + (x.cond or "") for _l, _i, x, _p in walk_nodes(n.then))
        every = "\n".join(rest)
        sets = len(re.findall(r"(?m)(?<![\w.>*])%s = " % w, every))
        if not re.match(r"^t\d+$", w) or len(re.findall(r"\b%s\b" % w, every)) != sets + 1 or \
                any(re.search(r"(?<![\w.>])%s [-+*/|&^]?= " % v, inside) for v in re.findall(r"\b(?:t\d+|a\d+)\b", M)):
            continue

        def arms(ls):
            for q, x in enumerate(ls):
                if x.kind != "if":
                    if x.kind != "stmt":
                        raise degoto.Fail("one_store")
                    continue
                r = _own_return(x.then, M)
                if r:
                    x.then[r[0]:] = [N("stmt", text="%s = %s;" % (w, r[1]))]
                    if x.els:
                        raise degoto.Fail("one_store")
                    x.els = arms(ls[q + 1:]) or None
                    return ls[:q + 1]
                if any(y.kind != "stmt" and y.kind != "if" for _l, _i, y, _p in walk_nodes([x])):
                    raise degoto.Fail("one_store")
            return ls
        try:
            new = arms(body)
        except degoto.Fail:
            continue
        if new is body:
            continue
        n.then = new + [n.then[-1]]
        load.text = load.text.replace("volatile ", "")
        lines[a:b] = decl + degoto.emit(lst)
        changed = True
    return "\n".join(lines) if changed else None
