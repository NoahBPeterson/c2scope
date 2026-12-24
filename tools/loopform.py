#!/usr/bin/env python3
"""Loops as the source wrote them, not as c2 left them (il2c_lift.first_form and .unit, /O2).

c2 turns a counted loop around (docs/c2/layout.md 5, loopopt): the test goes to the bottom with a copy of it ahead as a
guard, `a[i].f` becomes a pointer stepped by the element's size and moved to the field most accesses are near, a
second pointer stepped alike becomes the first plus a difference, a counter nothing else reads counts down to zero,
and a bound the loop does not change is read ahead of it. The lift writes that result, and cl runs the same passes on
it again: it moves the pointer once more, orders the loop's preheader by the new expressions and gives other
registers. undo(text) takes the steps back where every use of the variable is explained:

  range    `n = (d + c) >> 2` beside a stepped `c`              `for (; 1 < q - p; --q)` (branchform.unreduce)
  params   `t = a8; .. ++t ..`                                  the parameter a8 itself, read nowhere else
  rebase   `p = b + 28; do { .. p[-20] .. p[8] .. }`           `p = b; .. p[8] .. p[36]`
  diff     `d = q - p; do { c = *p; p[d] = c; ++p; }`           `*q = c; ++p; ++q`
  index    `o = 0; do { .. b[o] ..; o += 48; ++i; }`            `b[i * 48]` (o and i start together)
  scaled   `for (o = 0; o < 80; o += 4)`, `p < table_end`      a counter up to 20, `o` and `p` from it
  up       `if (n > 0) { do { ..; --n; } while (n != 0); }`     `for (i = 0; i < n; ++i)`
  fors     `if (0 < n) { do { ..; ++i; } while (i < n); }`      `for (; i < n; ++i)`
  sink     a value set between the guard and the loop            where the loop reads it (c2 took it out)
  predec   `.. p[-1] ..; --p;`                                  `--p; .. *p ..`
  bound    `n = p->n; for (; i < n; ++i)`                       `for (; i < p->n; ++i)` (the loop stores and calls nothing)

Only in versions tried later (MORE): merge / member (one pointer for a struct's and its member's), fields (`b[i].k` in
place of a pointer to the element), rebase without the pointer's own uses as evidence.

usage: loopform.py FILE.cpp [STEP,STEP..]                       the text after the steps (else STEPS)
"""
import copy, os, sys
import textre as re

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import branchform, degoto
from degoto import N, children, walk_nodes, negate
from ilshape import _top_ops

STEPS = ("range", "params", "diff", "scaled", "up", "index", "rebased", "sink", "predec", "whiles", "bound")
NAME = re.compile(r"\b(?:t\d+|a\d+|pa\d+|v_\w+)\b")
SET = re.compile(r"^(t\d+|a\d+|pa\d+|v_l\d+) = (.*);$")
WORD = re.compile(r"^\((?:int|char ?\*|unsigned int|unsigned|long)\)(?=[\w(*&-])")
MEM = re.compile(r"\*\(((?:unsigned |signed |volatile |const )*\w+) ?\*\)\(")
CALL = branchform.CALL
FLIP = {"<": ">", ">": "<", "<=": ">=", ">=": "<=", "==": "==", "!=": "!="}


# ---- expressions as sums ----

def strip(e):
    """e without its outer 4-byte casts and parentheses."""
    e = e.strip()
    while True:
        x = WORD.sub("", e).strip()
        if x.startswith("(") and degoto._pend(x, 0) == len(x) - 1:
            x = x[1:-1].strip()
        if x == e:
            return e
        e = x


def lin(e, consts={}):
    """({term: factor}, constant) of a 4-byte sum; a term is a variable or the text of anything else."""
    e = strip(e)
    if re.match(r"^-?\d+$", e):
        return {}, int(e)
    if e in consts:
        return {}, consts[e]
    ops = _top_ops(e)
    if ops and all(o in "+-" for _i, o in ops if o not in "*") and any(o in "+-" for _i, o in ops):
        parts, k, sign = [], 0, 1
        for i, o in ops:
            if o in "+-":
                parts.append((sign, e[k:i]))
                k, sign = i + 1, 1 if o == "+" else -1
        parts.append((sign, e[k:]))
        out, c = {}, 0
        for s, p in parts:
            t, k_ = lin(p, consts)
            c += s * k_
            for a, f in t.items():
                out[a] = out.get(a, 0) + s * f
        return {a: f for a, f in out.items() if f}, c
    if len(ops) == 1 and ops[0][1] == "*":
        (a, x), (b, y) = lin(e[:ops[0][0]], consts), lin(e[ops[0][0] + 1:], consts)
        if not a or not b:
            t, m, k = (b, x, y) if not a else (a, y, x)
            return ({v: f * m for v, f in t.items() if f * m}, k * m)
    return {e: 1}, 0


def write(t, c, first=None):
    """A sum as an address: `(char*)(a) + b*4 + 12`, the term `first` (else the first of factor 1) as the pointer."""
    p = first if t.get(first) == 1 else next((a for a, f in t.items() if f == 1), None)
    if p is None:
        return None
    out = "(char*)(%s)" % p
    for a, f in t.items():
        if a != p:
            out += (" + (%s)" % a if f == 1 else " - (%s)" % a if f == -1 else " + (%s)*%d" % (a, f))
    return out + (" + %d" % c if c > 0 else " - %d" % -c if c else "")


def addresses(x, fn):
    """The text x with every `*(T*)(SUM)` whose fn(SUM) is not None written with it, inner ones first."""
    out, i = "", 0
    while True:
        m = MEM.search(x, i)
        if not m:
            return out + x[i:]
        e = degoto._pend(x, m.end() - 1)
        inner = addresses(x[m.end():e], fn)
        new = fn(inner)
        out += x[i:m.end()] + (inner if new is None else new) + ")"
        i = e + 1


def count(x, v):
    if not re.match(r"^\w+$", v):
        return (x or "").count(v)
    return len(re.findall(r"\b%s\b" % re.escape(v), x or ""))


# ---- loops ----

class Loop:
    """A `do` loop that ends its statement list: the guard around it, the statements ahead, its stepped variables."""

    def __init__(self, u, lst, n, path):
        self.u, self.lst, self.n = u, lst, n
        self.i = degoto._idx(lst, n)
        self.guard = None
        self.nested = any(x[0].kind in ("do", "while", "for") for x in path or ())
        if path and path[-1][0].kind == "if" and path[-1][1] == "then" and not path[-1][0].els and lst[-1] is n:
            self.guard, _role, self.outer = path[-1]
        self.ahead = [(lst, k) for k in range(self.i - 1, -1, -1)]
        if self.guard is not None:
            g = degoto._idx(self.outer, self.guard)
            self.ahead += [(self.outer, k) for k in range(g - 1, -1, -1)]
        self.inside = [x for _l, _i, x, _p in walk_nodes(n.body)]
        self.text = "\n".join([(x.text or "") + "\n" + (x.cond or "") for x in self.inside] + [n.cond])
        self.jumps = degoto._escapes(n.body) and any(x.kind == "continue" for x in self.inside)

    def sets(self, v):
        if not re.match(r"^\w+$", v):              # (a value read from memory: not followed)
            return [v]
        return [x for x in self.inside if x.kind == "stmt" and re.match(r"^%s (?:[-+*/|&^]|<<|>>)?= " % v, x.text)] + \
               [x for x in self.inside + [self.n] if re.search(r"[(,&] ?%s = |&\(?%s\b" % (v, v), (x.text or "") + (x.cond or ""))]

    def steps(self):
        """{variable: (step, its statement)} of the variables the loop's own level moves by a constant once."""
        out = {}
        for x in self.n.body:
            m = x.kind == "stmt" and SET.match(x.text)
            if m:
                t, c = lin(m.group(2), self.u.consts)
                if t == {m.group(1): 1} and c and len(self.sets(m.group(1))) == 1:
                    out[m.group(1)] = (c, x)
        return out

    def derived(self):
        """A stepped variable still starts at another one's start (merge did not join them)?"""
        st = self.steps()
        for v in st:
            e = self.entry(v)
            if e and set(lin(e[2], self.u.consts)[0]) & (set(st) - {v}):
                return True
        return False

    def entry(self, v):
        """(list, index, expression) of v's assignment ahead of the loop, nothing between that changes it."""
        seen = ""
        if not re.match(r"^\w+$", v):
            return None
        for lst, k in self.ahead:
            x = lst[k]
            if x.kind != "stmt" and not (x.kind == "if" and not re.search(r"\b%s\b" % v, "\n".join(degoto.emit([x])))):
                return None
            m = x.kind == "stmt" and SET.match(x.text)
            if m and m.group(1) == v:
                for w in NAME.findall(m.group(2)):
                    if re.search(r"(?m)^\s*%s = |&\(?%s\b" % (w, w), seen):
                        return None
                return lst, k, m.group(2)
            seen += "\n".join(degoto.emit([x])) + "\n"
        return None

    def early(self, v):
        """Is v read between its assignment ahead of the loop and the loop?"""
        e = self.entry(v)
        for lst, k in self.ahead:
            if e and lst is e[0] and k == e[1]:
                break
            if count("\n".join(degoto.emit([lst[k]])), v):
                return True
        return False

    def live(self, v):
        """Is v read after the loop?"""
        if not re.match(r"[ta]\d+$", v):           # (a local of the frame: read nowhere else at all)
            t, e = self.u.text(), self.entry(v)
            return bool(re.search(r"&\(?%s\b" % v, t)) or not e or \
                count(t, v) != count(self.text, v) + 1 + count(e[2], v) + bool(re.search(r"(?m)^\s+[\w ]+ %s;$" % v, t))
        after, _d = branchform.liveness(self.u)
        return v in after[id(self.guard if self.guard is not None else self.n)]

    def drop(self, node):
        for lst in (self.n.body, self.lst) + ((self.outer,) if self.guard is not None else ()):
            for k, x in enumerate(lst):
                if x is node:
                    del lst[k]
                    return

    def replace(self, v, addr, other, step, skip=()):
        """Every use of v in the loop: addr(terms, constant) -> the new (terms, constant), other: the text elsewhere.
        After v's own step the uses read v + step."""
        past = [False]

        def rewrite(x, k):
            def one(inner):
                t, c = lin(inner)
                if v not in t:
                    return None
                f = t[v]
                r = addr(t, c + f * k)
                return re.sub(r"\b%s\b" % v, "\2", write(*r)) if r else None     # (v itself there is the new v)
            x = addresses(x, one)
            o = other if not k else "(%s + %d)" % (other, k) if k > 0 else "(%s - %d)" % (other, -k)
            return re.sub(r"\b%s\b" % v, "\0", x).replace("(\0)", o if o.startswith("(") else "(%s)" % o).replace("\0", o).replace("\2", v)

        def go(lst, top):
            for x in lst:
                k = step[0] if past[0] else 0
                if x is step[1]:
                    past[0] = True
                    continue
                if x in skip:
                    continue
                if x.text and count(x.text, v):
                    x.text = rewrite(x.text, k)
                if x.cond and x.kind != "do" and count(x.cond, v):
                    x.cond = rewrite(x.cond, k)
                for _r, sub in children(x):
                    go(sub, False)
                if x.cond and x.kind == "do" and count(x.cond, v):
                    x.cond = rewrite(x.cond, k)
        go(self.n.body, True)
        if count(self.n.cond, v):
            self.n.cond = rewrite(self.n.cond, step[0])


def _fresh(u, like):
    k = max([int(x) for x in re.findall(r"\bt(\d+)\b", u.text())] + [5000]) + 1
    u.decls.append("    %s t%d;" % (like, k))
    return "t%d" % k


def effects(lst):
    """Does a path that goes round the loop store to memory or call? (What runs only on the way out does not count.)"""
    def go(b, top):
        if b and not degoto.falls(b) and b[-1].kind in ("ret", "break"):
            return False
        for x in b:
            t = (x.text or "") + " " + (x.cond or "")
            if CALL.search(t) or x.kind == "stmt" and re.match(r"^(?:\*\(|v_\w+(?:\[| =)|\(\*\(|\*\w+ =|\w+->)", t):
                return True
            if any(go(sub, False) for _r, sub in children(x)):
                return True
        return False
    return go(lst, True)


def _pure(x):
    return x.kind == "stmt" and SET.match(x.text) and not CALL.search(x.text)


# ---- the steps ----

def merge(u, L):
    """A pointer that starts a constant past another one of the same step: that one, its accesses further on."""
    st = L.steps()
    for v, (K, sv) in st.items():
        e = L.entry(v)
        if not e or L.live(v) or count(L.n.cond, v):
            continue
        T, C = lin(e[2], u.consts)
        if not T or C == 0 and len(T) != 1:
            continue
        for w, (Kw, sw) in st.items():
            if w == v or Kw != K:
                continue
            ew = L.entry(w)
            Tw, Cw = lin(ew[2], u.consts) if ew else ({w: 1}, 0)
            if T != Tw and T != {w: 1}:
                continue
            c = C if T == {w: 1} else C - Cw
            if T == {w: 1} and ew and L.ahead.index((ew[0], ew[1])) < L.ahead.index((e[0], e[1])):
                continue                           # (w is set again after v read it)
            if c < 0 or c == 0 and w > v and not L.live(w):
                continue
            body = L.n.body
            a, b = sorted((body.index(sv), body.index(sw)))
            if any(count(x.text, v) + count(x.cond, v) + count(x.text, w) + count(x.cond, w)
                   for y in body[a + 1:b] for _l, _k, x, _p in walk_nodes([y])):
                continue

            def addr(terms, k):
                terms = dict(terms)
                f = terms.pop(v)
                terms[w] = terms.get(w, 0) + f
                return terms, k + f * c, w
            L.replace(v, addr, "(%s + %d)" % (w, c) if c else w, (K, sv))
            L.drop(sv)
            L.drop(e[0][e[1]])
            return True
    return False


def member(u, L):
    """As merge, the second pointer kept as a value of each turn (`q = &p->m;`: a member's address is taken once)."""
    st = L.steps()
    for v, (K, sv) in st.items():
        e = L.entry(v)
        if not e or L.live(v) or count(L.n.cond, v):
            continue
        T, C = lin(e[2], u.consts)
        w = next((w for w, (k, _s) in st.items() if w != v and k == K and T == {w: 1} and C > 0), None)
        body = L.n.body
        if not w or any(count(x.text, v) + count(x.cond, v) + count(x.text, w) + count(x.cond, w)
                        for y in body[min(body.index(sv), body.index(st[w][1])) + 1:] if y not in (sv, st[w][1])
                        for _l, _k, x, _p in walk_nodes([y])):
            continue
        L.drop(e[0][e[1]])
        body.remove(sv)
        k = next(j for j, y in enumerate(body) if any(
            count(x.text, v) + count(x.cond, v) for _l, _i, x, _p in walk_nodes([y])))
        body.insert(k, N("stmt", text="%s = (int)(%s + (int)%d);" % (v, w, C)))
        return True
    return False


def fields(u, L):
    """`e = b + i * 48;` read only as `e[k]`: each access its own `b[i].k` (c2 joins the sums itself)."""
    st = L.steps()
    for lst, k, x, _p in list(walk_nodes(L.n.body)):
        m = x.kind == "stmt" and SET.match(x.text)
        if not m or not re.match(r"^t\d+$", m.group(1)) or CALL.search(x.text) or len(L.sets(m.group(1))) != 1:
            continue
        v, e = m.groups()
        T, C = lin(e, u.consts)
        if not any(a in st and abs(f) > 1 for a, f in T.items()) or L.live(v) or v in T:
            continue
        rest = [y for w in lst[k + 1:] for _l, _i, y, _q in walk_nodes([w])]
        seen = [0]

        def look(inner):
            seen[0] += lin(inner)[0].get(v, 0) == 1
        n, last, bad = 0, None, False
        for y in rest:
            c = count(y.text, v) + count(y.cond, v)
            if c:
                bad = bad or last == "effect"
                n += c
                for z in (y.text, y.cond):
                    if z:
                        addresses(z, look)
            if y.kind == "stmt" and "*(" in e and effects([y]) or y.kind == "stmt" and SET.match(y.text) and \
                    SET.match(y.text).group(1) in NAME.findall(e):
                last = "effect"
        if not n or bad or seen[0] != n or n != count(L.text, v) - 1:
            continue

        def addr(inner):
            t, c = lin(inner)
            if t.get(v) != 1:
                return None
            del t[v]
            out = dict(T)
            for a, f in t.items():
                out[a] = out.get(a, 0) + f
            return write(out, c + C, next((a for a, f in T.items() if f == 1), None))
        for y in rest:
            y.text = y.text and addresses(y.text, addr)
            y.cond = y.cond and addresses(y.cond, addr)
        lst.remove(x)
        return True
    return False


def sink(u, L):
    """A value c2 took out of the loop (set between the guard and the loop, never changed): where the loop reads it."""
    if L.guard is None:
        return False
    st = L.steps()
    store = effects(L.n.body)
    for x in reversed(L.lst[:L.i]):
        m = x.kind == "stmt" and SET.match(x.text)
        if not m or not m.group(1).startswith("t"):
            continue
        v, e = m.groups()
        if v in st or L.sets(v) or L.live(v) or CALL.search(e) or "volatile" in e or not count(L.text, v):
            continue
        if any(L.sets(w) for w in NAME.findall(e)) or count(u.text(), v) != count(L.text, v) + 2 or \
                any(count(y.text, v) for y in L.lst[:L.i] if y is not x):
            continue
        if ("*(" in e or "v_" in e) and store or not re.match(r"^(?:int|unsigned int)$", u.type(v) or "") or \
                lin(e, u.consts)[0] == {}:
            continue
        for y in L.inside:
            for f in ("text", "cond"):
                z = getattr(y, f)
                if z and count(z, v):
                    setattr(y, f, re.sub(r"\(%s\)|\b%s\b" % (v, v), lambda _m: "(%s)" % e, z))
        L.n.cond = re.sub(r"\(%s\)|\b%s\b" % (v, v), lambda _m: "(%s)" % e, L.n.cond)
        L.drop(x)
        return True
    return False


def predec(u, L):
    """Accesses at p - K .. p - 1 and `p = p - K` after them: `--p` first."""
    for v, (K, s) in L.steps().items():
        if K >= 0:
            continue
        body = L.n.body
        k = body.index(s)
        n, lo, hi = [0], [0], [-(1 << 30)]

        def look(inner):
            t, c = lin(inner)
            if t.get(v) == 1:
                n[0] += 1
                lo[0], hi[0] = min(lo[0], c), max(hi[0], c)
        for w in body[:k]:
            for _l, _i, x, _p in walk_nodes([w]):
                for y in (x.text, x.cond):
                    if y:
                        addresses(y, look)
        before = sum(count(x.text, v) + count(x.cond, v) for w in body[:k] for _l, _i, x, _p in walk_nodes([w]))
        if not n[0] or n[0] != before or lo[0] < K or hi[0] >= 0:
            continue

        def back(inner):
            t, c = lin(inner)
            return write(t, c - K, v) if t.get(v) == 1 else None
        for w in body[:k]:
            for _l, _i, x, _p in walk_nodes([w]):
                x.text = x.text and addresses(x.text, back)
                x.cond = x.cond and addresses(x.cond, back)
        body.remove(s)
        body.insert(next(j for j, w in enumerate(body) if any(
            count(x.text, v) + count(x.cond, v) for _l, _i, x, _p in walk_nodes([w]))), s)
        return True
    return False


def _gaddr(t):
    """A sum of one g_<address> and a constant as a number."""
    T, C = t
    if len(T) == 1:
        a, f = next(iter(T.items()))
        m = re.match(r"^&?g_([0-9a-f]{8})$", a)
        if m and f == 1:
            return int(m.group(1), 16) + C


def scaled(u, L):
    """A counter that is the offset or the address itself (`for (o = 0; o < 80; o += 4)`, `p < end`): an index."""
    st = L.steps()
    c = _cmp(L.n.cond)
    if not c or c[1] not in ("<", "!=", ">", ">="):
        return False
    v = strip(c[0])
    if v not in st or abs(st[v][0]) == 1 or L.live(v) or L.early(v):
        return False
    K, sv = st[v]
    e = L.entry(v)
    if not e:
        return False
    a, b = lin(e[2], u.consts), lin(c[2], u.consts)
    glob = _gaddr(a)
    if not a[0] and not b[0]:
        A, B, base = a[1], b[1], None
        if K > 0 and A:
            return False
        if not re.search(r"\+ \(?%s\b|\+ \(int\)\(%s\b" % (v, v), L.text):
            return False                           # (a plain counter with that step)
    elif glob is not None and _gaddr(b) is not None and K > 0:
        A, B, base = 0, _gaddr(b) - glob, strip(e[2])
    else:
        return False
    if K > 0 and (B % K or B <= A) or K < 0 and A % -K:
        return False
    body = L.n.body
    if any(count(x.text, v) + count(x.cond, v) for y in body[body.index(sv) + 1:] for _l, _k, x, _p in walk_nodes([y])):
        return False
    i = next((w for w, s in st.items() if s[0] == 1 and w != v and L.entry(w) and
              lin(L.entry(w)[2], u.consts) == ({}, 0)), None) if K > 0 else None
    if i and any(count(x.text, i) + count(x.cond, i) for y in body[body.index(st[i][1]) + 1:]
                 for _l, _k, x, _p in walk_nodes([y])):
        return False
    k = abs(K)
    if i is None:
        i = _fresh(u, "int")
        sv.text = "%s = (int)(%s %s (int)1);" % (i, i, "+" if K > 0 else "-")
        e[0][e[1]].text = "%s = (int)((int)%d);" % (i, A // k)
        drop = False
    else:
        drop = True

    def addr(terms, c_):
        terms = dict(terms)
        f = terms.pop(v)
        if f != 1:
            return None
        if base:
            terms[base] = 1
        terms[i] = terms.get(i, 0) + k
        return terms, c_, base
    L.replace(v, addr, "(%s%s*%d)" % (base + " + " if base else "", i, k), (0, sv))
    L.n.cond = "%s %s (int)%s" % (i, "<" if K > 0 else c[1], B // k if K > 0 or B % k == 0 and c[1] != ">" else
                                  "(%d)" % (B // k)) if K > 0 else "%s >= (int)0" % i
    if K < 0 and not (c[1] == ">" and B == K or c[1] == ">=" and B == 0):
        raise degoto.Fail("bound")
    if drop:
        L.drop(sv)
        L.drop(e[0][e[1]])
    return True


WHILES = [False]                                   # fors: a loop without steps too, as `while`
PLAIN = [True]                                     # rebase: also without a `p - 28` that shows where p was


def rebase(u, L):
    """A pointer that starts a constant past another value: at that value, its accesses that much further on."""
    for v, st in L.steps().items():
        e = L.entry(v)
        if not e or L.live(v):
            continue
        t, c = lin(e[2], u.consts)
        if not c or len(t) != 1 or list(t.values()) != [1] or "&" in e[2] or "g_" in e[2]:
            continue
        b = next(iter(t))
        bad = [False]

        def addr(terms, k):
            terms = dict(terms)
            return terms, k + c * terms[v], v
        uses = count(L.text, v) - 2
        n = [0]

        def look(inner):
            n[0] += lin(inner)[0].get(v, 0) == 1
        for x in L.inside:
            for y in (x.text, x.cond):
                if y:
                    addresses(y, look)
        own = re.compile(r"\(%s (?:\+ (?:\(int\))?\(?-%d\)?|- (?:\(int\))?\(?%d\)?)\)" % (v, c, c))
        here = len(own.findall(L.text))
        if not n[0] or not here and (n[0] != uses or not PLAIN[0]):
            continue                               # (the pointer itself is used: `p + 28` would be a new value)
        for x in L.inside + [L.n]:                 # (`p - 28`: the pointer the source has)
            for f in ("text", "cond"):
                if getattr(x, f):
                    setattr(x, f, own.sub("(\1)", getattr(x, f)))
        L.replace(v, addr, "(\1 + (int)%d)" % c if c > 0 else "(\1 - (int)%d)" % -c, (0, st[1]))
        for x in L.inside + [L.n]:
            for f in ("text", "cond"):
                if getattr(x, f):
                    setattr(x, f, getattr(x, f).replace("\1", v))
        m = re.match(r"^(?:t|a)\d+$", b)
        lst, k, _e = e
        if m and count(u.text(), b) == 3 + (b[0] == "a") * -1 and u.type(b) == u.type(v):
            del lst[k]                             # the value it starts at is read here only: that variable itself steps
            branchform._rename(u.body, {v: b})
        else:
            lst[k].text = "%s = (int)(%s);" % (v, b)
        return True
    return False


def diff(u, L):
    """`d = q - p`, read only as `p + d + k` in addresses: q itself, stepped beside p."""
    st = L.steps()
    for d in sorted(set(NAME.findall(L.text))):
        if d in st or L.sets(d) or L.live(d):
            continue
        e = L.entry(d)
        if not e:
            continue
        T, C = lin(e[2], u.consts)
        if -1 not in T.values() or len(T) != 2:
            continue
        for p, (K, s) in st.items():
            pe = L.entry(p)
            n = [0]

            def look(inner):
                t = lin(inner)[0]
                n[0] += t.get(d) == 1 and t.get(p) == 1
            for x in L.inside:
                for y in (x.text, x.cond):
                    if y:
                        addresses(y, look)
            if not n[0] or n[0] != count(L.text, d):
                continue
            if pe:
                P, PC = lin(pe[2], u.consts)
            else:
                P, PC = {p: 1}, 0
            start = {a: T.get(a, 0) + P.get(a, 0) for a in set(T) | set(P)}
            for _k in range(4):                    # `s = p; d = q - s`, `p = s; d = q - s`
                a = next((a for a, f in start.items() if f == -1), None)
                ye = a and L.entry(a)
                if not ye:
                    break
                del start[a]
                for y, g in lin(ye[2], u.consts)[0].items():
                    start[y] = start.get(y, 0) - g
                PC -= lin(ye[2], u.consts)[1]
            start = {a: f for a, f in start.items() if f}
            if list(start.values()) != [1]:
                continue
            c = C + PC
            q = _fresh(u, "int")

            def addr(terms, k):
                return dict([(q, 1)] + [(a, f) for a, f in terms.items() if a not in (p, d)]), k, q
            past = L.n.body.index(s)
            L.replace(d, addr, "0", (0, None))
            base = next(iter(start))
            at, node = L.entry(base), e[0][e[1]]
            node.text = "%s = (int)(%s%s);" % (q, base, " + (int)%d" % c if c else "")
            if at and re.match(r"^t\d+$", base) and "*(" not in at[2] and not CALL.search(at[2]) and \
                    count(u.text(), base) == 3:   # (its start, computed for the difference alone: after p's own)
                node.text = "%s = (int)(%s%s);" % (q, at[2], " + (int)%d" % c if c else "")
                L.drop(at[0][at[1]])
            L.n.body.insert(past + 1, N("stmt", text="%s = (int)(%s + (int)%d);" % (q, q, K) if K > 0 else
                                        "%s = (int)(%s - (int)%d);" % (q, q, -K)))
            return True
    return False


def index(u, L):
    """A variable stepped by K * k beside a counter stepped by k, both from a known start: `start + i * K`."""
    st = L.steps()
    cs = [(i, s) for i, s in st.items() if s[0] == 1 and L.entry(i) and lin(L.entry(i)[2], u.consts) == ({}, 0) and
          count(L.n.cond, i)]
    for i, (_one, si) in cs:
        for v, (K, sv) in st.items():
            if v == i or abs(K) == 1 or L.live(v) or L.early(v) or count(L.n.cond, v):
                continue
            e = L.entry(v)
            if not e:
                continue
            T, C = lin(e[2], u.consts)
            T = {a: f for a, f in T.items() if a != i}     # (`o = i;` where i is 0)
            if len(T) > 1 or any(f != 1 for f in T.values()) or any(L.sets(a) or a in st for a in T) or \
                    any(not re.match(r"^\w+$", a) for a in T):
                continue
            body = L.n.body
            a, b = sorted((body.index(si), body.index(sv)))
            if any(count(x.text, v) + count(x.cond, v) + count(x.text, i) + count(x.cond, i)
                   for y in body[a + 1:] if y not in (si, sv) for _l, _k, x, _p in walk_nodes([y])):
                continue

            def addr(terms, k):
                terms = dict(terms)
                f = terms.pop(v)
                if f != 1:
                    return None
                for a_, f_ in T.items():
                    terms[a_] = terms.get(a_, 0) + f_
                terms[i] = terms.get(i, 0) + K
                return terms, k + C, next(iter(T), None)
            base = next(iter(T), None)
            L.replace(v, addr, "(%s%s%s*%d)" % (base + " + " if base else "", "%d + " % C if C else "", i, K), (K, sv))
            L.drop(sv)
            L.drop(e[0][e[1]])
            return True
    return False


def _cmp(c):
    ops = [x for x in degoto._top_ops(degoto._strip(c))]
    c = degoto._strip(c)
    if len(ops) != 1 or ops[0][1] not in FLIP:
        return None
    k, o = ops[0]
    return c[:k].strip(), o, c[k + len(o):].strip()


def up(u, L):
    """A counter only counted down to zero from n under a signed `n > 0`: counted up to n."""
    if L.jumps:
        return False
    c = _cmp(L.n.cond)
    e = c and L.entry(strip(c[0]))
    fixed = e and lin(e[2], u.consts)
    fixed = fixed[1] if fixed and not fixed[0] and fixed[1] > 0 else None
    if L.guard is None and fixed is None:
        return False
    g = _cmp(L.guard.cond) if fixed is None else (c[0], ">", "0")
    if not c or not g or c[1] != "!=" or lin(c[2], u.consts) != ({}, 0) or g[1] not in (">", "!=") or \
            lin(g[2], u.consts) != ({}, 0):
        return False
    v, st = strip(c[0]), L.steps()
    if not any(w != v and abs(k) > 1 and L.entry(w) and not L.live(w) and not (set(NAME.findall(L.entry(w)[2])) & {v}) and
               re.search(r"\+ \(?%s\b|\(int\)\(%s\)" % (w, w) if lin(L.entry(w)[2], u.consts)[0] == {} else r"\b%s\b" % w,
                         L.text) for w, (k, _s) in st.items()):
        return False                               # (nothing beside it that an index would give: it may count down)
    uns = fixed is None and ("unsigned" in L.guard.cond or g[1] == "!=")
    if v not in st or st[v][0] != -1 or count(L.text, v) != 3 or L.live(v):
        return False
    e = L.entry(v)
    n = strip(g[0])
    if fixed is None and n != v and not (e and strip(e[2]) == n) or n != v and (L.sets(n) or not re.match(r"^\w+$", n)):
        return False
    i = _fresh(u, "int")
    st[v][1].text = "%s = (int)(%s + (int)1);" % (i, i)
    L.n.cond = "%s < %s" % (i, n) if not uns else "(unsigned int)(%s) < (unsigned int)(%s)" % (i, n)
    if fixed is not None:
        e[0][e[1]].text = "%s = (int)((int)0);" % i
        L.n.cond = "%s < (int)%d" % (i, fixed)
        return True
    L.outer.insert(degoto._idx(L.outer, L.guard), N("stmt", text="%s = (int)((int)0);" % i))
    L.guard.cond = L.n.cond
    if n != v:
        L.drop(e[0][e[1]])
    return True


def _key(c, u, sub):
    """A comparison's canonical form, the variables in sub at their start."""
    k = _cmp(c)
    if not k:
        return None
    uns = "(unsigned int)" in c or "(unsigned char)" in c and "*(unsigned char*)" in c

    def side(x):
        t, n = lin(re.sub(r"^\(unsigned char\)", "", x), u.consts)
        out = {}
        for a, f in t.items():
            T, C = sub.get(a, ({a: 1}, 0))
            n += f * C
            for y, g in T.items():
                y = re.sub(r"\((?:int|char\*)\)|[() ]", "", y)
                out[y] = out.get(y, 0) + f * g
        return tuple(sorted((a, f) for a, f in out.items() if f)), n
    a, b, o = side(k[0]), side(k[2]), k[1]
    if b < a:
        a, b, o = b, a, FLIP[o]
    return a, o, b, uns


def _tail_loads(L):
    """{t: expression} of loads right at the body's end that only the bottom test reads, with their statements."""
    out, b = {}, L.n.body
    for k in range(len(b) - 1, -1, -1):
        x = b[k]
        m = x.kind == "stmt" and SET.match(x.text)
        if not m or CALL.search(x.text):
            break
        if m.group(1) in L.steps():
            continue
        if count(L.text, m.group(1)) == 2 and count(L.n.cond, m.group(1)) == 1 and \
                ("*(" in m.group(2) or re.match(r"^\w+$", strip(m.group(2)))) and \
                not L.live(m.group(1)):
            out[m.group(1)] = (m.group(2), x)
        else:
            break
    return out


def fors(u, L):
    """The guard and the bottom test are one test: a `for` whose steps are the variables moved at the loop's end."""
    if L.guard is None or L.jumps:
        return False
    if L.derived():
        return False
    tail = _tail_loads(L)
    cond, gone = L.n.cond, []
    for t, (e, x) in tail.items():
        cond = re.sub(r"\(%s\)|\b%s\b" % (t, t), lambda _m: "(%s)" % e, cond)
        gone.append(x)
    st, sub = L.steps(), {}
    for v in set(NAME.findall(cond)):
        e = L.entry(v)
        if v in st:
            if e and all(re.match(r"^\w+$", a) for a in lin(e[2], u.consts)[0]):
                sub[v] = lin(e[2], u.consts)
        elif L.sets(v):
            return False
        elif e and re.match(r"^[\w ()]+$", e[2]):
            sub[v] = lin(e[2], u.consts)
    a, b = _key(cond, u, sub), _key(L.guard.cond, u, sub)
    c = _cmp(cond)
    if a and b and a[1] == "!=" and b[1] == "<" and b[3] and (a[0], a[2]) == (b[0], b[2]) and b[0] == ((), 0) and \
            strip(c[0]) in st and strip(c[2]) == "0":
        cond, a = "(unsigned int)(%s) > (unsigned int)0" % strip(c[0]), b     # (`n > 0` unsigned, tested as `n != 0`)
    if not a or a != b and _key(cond, u, {}) != b and _key(L.guard.cond, u, {}) != _key(cond, u, {}):
        return False
    pre = L.lst[:L.i]
    if KEEPHALF[0] and c[1] == "!=" and strip(c[2]) == "0" and any(
            x.kind == "stmt" and SET.match(x.text) and SET.match(x.text).group(1) == strip(c[0]) and
            re.match(r"^\w+$", strip(SET.match(x.text).group(2))) and count(L.guard.cond, strip(SET.match(x.text).group(2)))
            for x in pre):
        return False                               # (`if (n) { k = n; do .. while (--k); }`: the copy is behind the test)
    if any(not (_pure(x) and (SET.match(x.text).group(1) in st)) and not re.match(r"^[\w ]+ \w+(?:\[\d+\])?;$", x.text or "")
           for x in pre):
        return False                               # (values the loop does not change, read ahead of it)
    body = [x for x in L.n.body if x not in gone]
    inc = []
    for v, (_k, x) in sorted(st.items(), key=lambda z: body.index(z[1][1]), reverse=True):
        if not any(count(y.text, v) + count(y.cond, v) for w in body[body.index(x) + 1:]
                   for _l, _i, y, _p in walk_nodes([w])):
            body.remove(x)                         # (the scheduler moves the steps up: nothing reads it after this)
            inc.insert(0, x.text[:-1])
    if not inc and not WHILES[0]:
        return False
    g = degoto._idx(L.outer, L.guard)
    new = N("for", text="; %s; %s" % (cond, ", ".join(inc)), body=body) if inc else N("while", cond=cond, body=body)
    if id(L.n) in u.loops:
        u.loops[id(new)] = u.loops[id(L.n)][0], new
    L.outer[g:g + 1] = pre + [new]
    return True


def params(u, L):
    """`t = a8; .. --t ..` where a8 is read nowhere else: the parameter itself steps (a copy the machine
    code shows is `pa8`, paramslots.py, and stays)."""
    for v, (_k, _s) in L.steps().items() if not L.nested else ():     # (the next round starts again at a8)
        e = L.entry(v)
        a = e and strip(e[2])
        if v[0] != "t" or not a or not re.match(r"^a\d+$", a) or not re.search(r"\bint %s\b" % a, u.sig) or count(u.text(), a) != 2 or \
                u.type(v) != "int" or len(re.findall(r"(?m)^\s*%s = " % v, u.text())) != 2:
            continue
        e[0].pop(e[1])
        branchform._rename(u.body, {v: a})
        return True
    return False


def bound(u, node, lst):
    """A `for` whose bound is a value read just ahead and used nowhere else: computed in the test, when no path round
    the loop stores or calls (c2 took it out of the loop: a source's `i < v.size()`)."""
    parts = node.text.split("; ")
    if len(parts) != 3 or effects(node.body):
        return False
    i, cond, gone = degoto._idx(lst, node), parts[1], []
    whole, inner = u.text(), node.text + "\n" + "\n".join(degoto.emit(node.body))
    for k in range(i - 1, max(-1, i - 9), -1):
        x = lst[k]
        m = x.kind == "stmt" and SET.match(x.text)
        if not m or CALL.search(x.text):
            break
        v, e = m.groups()
        if count(cond, v) != 1 or KEEPHALF[0] and "volatile" in e:       # (a read of its own, once)
            continue
        kept = [y.text for y in lst[k + 1:i] if y not in gone]
        if not re.match(r"^t\d+$", v) or count(whole, v) != 3 or any(
                re.search(r"(?m)(?:^|[(, ])%s = " % w, t) for w in NAME.findall(e) for t in kept + [inner]):
            continue
        cond = re.sub(r"\(%s\)|\b%s\b" % (v, v), lambda _m: "(%s)" % e, cond)
        gone.append(x)
    if not gone or not any("*(" in SET.match(x.text).group(2) for x in gone):
        return False
    parts[1] = cond
    node.text = "; ".join(parts)
    for x in gone:
        lst.remove(x)
    return True


def _consts(u):
    """{t: number} of the variables set once, to a number."""
    t, out = u.text(), {}
    for m in re.finditer(r"(?m)^\s+(t\d+) = \(int\)\(\(int\)(?:\((-\d+)\)|(\d+))\);$", t):
        if len(re.findall(r"\b%s (?:[-+*/|&^]|<<|>>)?= |&\(?%s\b" % (m.group(1), m.group(1)), t)) == 1:
            out[m.group(1)] = int(m.group(2) or m.group(3))
    return out


METHOD = re.compile(r"(?m)^    __forceinline [\w *]+? f(\([^\n]*\)) \{\n((?:        [^\n]*\n|\n)*)    \}$")


def undo(text, steps=STEPS):
    """The unit with its loops as above (the lifted function's and those of the member functions the lift took out of
    it), or None when nothing changed."""
    if "do {" not in text:
        return None

    def method(m):
        try:
            x = "do {" in m.group(2) and body("void __cdecl FUN_00000000%s\n{\n%s\n}\n" % (
                m.group(1), re.sub(r"(?m)^    ", "", m.group(2).rstrip("\n"))), steps)
        except degoto.Fail:
            x = None
        if not x:
            return m.group(0)
        x = x[x.index("\n{\n") + 3:x.rindex("\n}")]
        return text[m.start():m.start(2)] + re.sub(r"(?m)^(?=.)", "    ", x) + "\n    }"
    x = METHOD.sub(method, text)
    if "range" in steps:                           # (a predicate passed on each turn is an object then: sparam)
        try:
            y = branchform._tree(branchform.unreduce)(x)
            x = y and branchform.sparam(y) or y or x
        except degoto.Fail:
            pass
    try:
        x = body(x, steps) or x
    except degoto.Fail:
        pass
    return x if x != text else None


def level(u, keep=()):
    """A loop body that ends in `if (c) { A } else { leave }` where A steps variables: `if (!c) { leave } A`, the steps on
    the loop's own level, where the other steps look for them."""
    for _l, _i, n, _p in list(walk_nodes(u.body)):
        z = n.body[-1] if n.kind == "do" and n.cond not in ("0", "1") and n.body and u.loops[id(n)][0] not in keep else None
        if z is None or z.kind != "if" or not z.els:
            continue
        go, out = degoto.falls(z.then), degoto.falls(z.els)
        if go == out or (z.els if go else z.then)[-1].kind not in ("ret", "break"):
            continue
        on, off = (z.then, z.els) if go else (z.els, z.then)
        if any(x.kind == "stmt" and SET.match(x.text) and lin(SET.match(x.text).group(2))[0] == {SET.match(x.text).group(1): 1} for x in on):
            n.body[-1:] = [N("if", cond=degoto.negate(z.cond) if go else z.cond, then=off)] + on


KEEPHALF = [os.environ.get("L2C_LOOPHALF", "1") == "1"]


def half(n):
    """Is this `for` one that c2's loop was not taken back to: a counter and, stepped beside it, a pointer that index
    could not write as the counter's (its start is no plain value)?"""
    st = [re.match(r"^\s*(\w+) = (.*)$", x) for x in n.text.split(";", 2)[2].split(", ")]
    if len(st) < 2 or not all(st):
        return False
    by = {m.group(1): lin(m.group(2)) for m in st}
    by = {v: c for v, (t, c) in by.items() if t == {v: 1}}
    at = "\n".join(degoto.emit(n.body))
    cond = n.text.split(";", 2)[1]
    return " < " in cond and any(c == 1 for v, c in by.items() if count(cond, v)) and any(
        abs(c) > 1 and not count(cond, v) and any(count(m.group(0), v) for m in re.finditer(r"\*\([\w ]+\*\)\(.*", at))
        for v, c in by.items())


def body(text, steps):
    """undo for the last function of text; a loop it leaves half done stays as it was."""
    x, halves = _body(text, steps, ())
    if halves:
        x, _h = _body(text, steps, halves)
    return x


def _body(text, steps, keep):
    u = branchform.Unit(text)
    changed = False
    u.loops = {id(n): (k, n) for k, (_l, _i, n, _p) in enumerate(walk_nodes(u.body)) if n.kind == "do"}
    loop = lambda n: u.loops.get(id(n), (None,))[0]
    level(u, keep)
    for step in steps:
        if step == "range":
            continue
        PLAIN[0] = step == "rebase"
        WHILES[0] = step == "whiles"
        step = step.replace("whiles", "fors").replace("rebased", "rebase")   # (rebased: only with the pointer's own uses as evidence)
        for _round in range(40):
            u.consts = _consts(u)
            hit = False
            for lst, i, n, path in list(walk_nodes(u.body)):
                if keep and loop(n) in keep:
                    continue
                if step == "bound":
                    hit = n.kind == "for" and bound(u, n, lst)
                elif n.kind == "do" and n.cond not in ("0", "1"):
                    hit = globals()[step](u, Loop(u, lst, n, path))
                if hit:
                    break
            if not hit:
                break
            changed = True
    x = u.text() if changed else None
    if x and text.endswith("\n") and x.endswith("\n\n"):
        x = x[:-1]
    halves = () if keep or not changed or not KEEPHALF[0] else tuple(
        loop(n) for _l, _i, n, _p in walk_nodes(u.body) if n.kind == "for" and loop(n) is not None and half(n))
    return x if x != text else None, halves


MORE = (("+loop", STEPS), ("+loopfield", STEPS[:6] + ("fields",) + STEPS[6:]),
        ("+loopat", STEPS[:-2] + ("rebase",) + STEPS[-2:]), ("+loopfor", ("sink", "whiles")),
        ("+loopone", ("merge",) + STEPS[:-2] + ("rebase",) + STEPS[-2:]), ("+loopptr", ("diff", "up", "predec", "whiles")),
        ("+loopkeep", ("diff", "scaled", "up", "index", "rebased", "predec")))


def variants(vs, limit=8):
    """[(name, text)]: the first readings of vs with their loops undone, then further undone (rebase: every pointer at
    its element's start; merge: one pointer for the two of a struct's member) or less, a pointer a pointer still."""
    out, have = [], {t for _n, t in vs}
    for tag, steps in MORE:
        for n, t in vs[:limit if tag == "+loop" else 3]:
            try:
                x = undo(t, steps)
            except Exception:
                x = None
            if x and x not in have:
                have.add(x)
                out.append((n + tag, x))
    return out


if __name__ == "__main__":
    print(undo(open(sys.argv[1]).read(), sys.argv[2].split(",") if len(sys.argv) > 2 else STEPS))
