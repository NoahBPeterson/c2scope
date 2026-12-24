"""exprform.py: expressions the source wrote where the lift has a chain of named steps (il2c_lift, /O2).

The lift has a temporary for each machine instruction. cl gives every named variable a register candidate and a copy of
its own, while a common subexpression it finds itself is numbered and placed otherwise (docs/c2/opt.md 3), so the two
compile differently. Each rule here undoes one kind of step that only the compiler makes:

  shifts   `b = a + a; c = b + b; d = c + c;`                 `d = a * 8;` (cl's own strength reduction)
  maxs     `t = *p; u = *q; if (t <= u) t = u; *p = t;`       `*p = *p > *q ? *p : *q;`
  tests    `t = *p; if (t <= 0 || t > 4)`                     `if (*p <= 0 || *p > 4)`
  again    `if (c) { q = b + n; f(q); } else { q = b + n; .. } g(q);`: `b + n` written at each use
  predicate  a last parameter only passed on as the last argument: an object of one word by value (std::sort's helpers)
  steps    `n2 = n - 1; v = b << 8; p2 = p + 1; .. w = v + c` one variable stepped: `n = n - 1; v = b << 8; .. v = v + c`

Every rule takes a unit's text and returns the new text, or None when it changes nothing.
"""
import re

import branchform
import degoto
from branchform import CALL, VAR, core, liveness, _DEF, _rename, _tree, _txt
from degoto import N, walk_nodes

_LOADED = re.compile(r"^\(*\*\((?:unsigned )?(?:int|short|char)\*\)\(\(char\*\)\((?:\(int\)\()?(t\d+|a\d+|self)\)*(?: [+-] \d+)?\)+$")


def _ints(u):
    return {m.group(1) for d in u.decls for m in [re.match(r"^\s+int (t\d+);$", d)] if m}


def _count(u, t):
    r = re.compile(r"\b%s\b" % t)
    return sum(len(r.findall(_txt(n))) for _l, _i, n, _p in walk_nodes(u.body))


def _drop(u, node):
    for lst, _i, n, _p in walk_nodes(u.body):
        if n is node:
            del lst[degoto._idx(lst, n)]
            return


def _taken(u, t):
    return any(re.search(r"&\(?%s\b" % t, _txt(n)) for _l, _i, n, _p in walk_nodes(u.body))


def shifts(u):
    ints, ch = _ints(u), False
    while True:
        hit = None
        _a, defs = liveness(u)
        d1 = {}
        for t, e, n in defs:
            d1.setdefault(t, []).append((e, n))
        for t, e, n in defs:
            m = re.match(r"^(t\d+) \+ (t\d+)$", core(e))
            if not m or m.group(1) != m.group(2) or t not in ints or len(d1[t]) != 1:
                continue
            q = m.group(1)
            if q not in ints or len(d1.get(q, ())) != 1 or _count(u, q) != 3 or _taken(u, q):
                continue
            x = re.match(r"^(t\d+)(?: \+ (t\d+)| \* \(int\)(\d+))$", core(d1[q][0][0]))
            if not x or x.group(2) and x.group(2) != x.group(1):
                continue
            hit = (n, d1[q][0][1], t, x.group(1), 2 * int(x.group(3) or 2))
            break
        if not hit:
            return ch
        n, nq, t, b, k = hit
        if len(d1.get(b, ())) > 1:                       # (b may be another value by then)
            return ch
        n.text = "%s = (int)(%s * (int)%d);" % (t, b, k)
        _drop(u, nq)
        ch = True


def _run(lst, i, k=8):
    """The plain statements right before lst[i], nearest first: (index, variable, expression)."""
    j = i - 1
    while j >= 0 and i - j <= k and lst[j].kind == "stmt":
        m = _DEF.match(lst[j].text)
        if not m or CALL.search(m.group(2)):
            return
        yield j, m.group(1), m.group(2)
        j -= 1


def _load(e):
    e = core(e)
    return e if _LOADED.match(e) and "volatile" not in e else None


def maxs(u):
    """The maximum / minimum of two values, stored or used after: both read again on the arm that is taken."""
    ch = False
    for lst, _i, n, _p in list(walk_nodes(u.body)):
        if n.kind != "if" or n.els or len(n.then) != 1 or n.then[0].kind != "stmt":
            continue
        m = _DEF.match(n.then[0].text)
        c = re.match(r"^\(?(t\d+) (<=|<|>|>=) (t\d+)\)?$", n.cond.strip())
        if not m or not c or not re.match(r"^t\d+$", core(m.group(2))):
            continue
        t, v = m.group(1), core(m.group(2))
        x, op, y = c.groups()
        if {x, y} != {t, v}:
            continue
        i = degoto._idx(lst, n)
        got = {a: (j, _load(e)) for j, a, e in reversed(list(_run(lst, i, 4)))}
        if t not in got or v not in got or not got[t][1] or not got[v][1]:
            continue
        if x == v:
            op = {"<": ">", "<=": ">=", ">": "<", ">=": "<="}[op]
        # kept where the test fails: t OP' v
        keep = {"<=": ">", "<": ">=", ">=": "<", ">": "<="}[op]
        A, B = got[t][1], got[v][1]
        lst[i] = N("stmt", text="%s = (int)(%s %s %s ? %s : %s);" % (t, "(int)" + A, keep, "(int)" + B, "(int)" + A, "(int)" + B))
        after, _d = liveness(u)
        for a in (t, v):
            j = next((j for j in range(degoto._idx(lst, lst[i]) - 1, -1, -1) if lst[j].kind == "stmt" and
                      re.match(r"^%s = " % a, lst[j].text)), None)
            if j is not None and (a == t or a not in after[id(lst[i])]):
                del lst[j]
                i -= 1
        k = i + 1                                        # the one store that reads it takes the expression
        while k < len(lst) and lst[k].kind == "stmt" and k < i + 4 and _DEF.match(lst[k].text) and \
                _pure(_DEF.match(lst[k].text).group(2)) and not re.search(r"\b%s\b" % t, lst[k].text) and not re.search(
                r"\b%s\b" % _DEF.match(lst[k].text).group(1), lst[i].text):
            k += 1
        if k < len(lst) and lst[k].kind == "stmt":
            s = re.match(r"^(\*\(int\*\)\([^=;]*\)) = \(int\)\(%s\);$" % t, lst[k].text)
            if s and _count(u, t) == 2 and not any(_DEF.match(x.text).group(1) in VAR.findall(s.group(1))
                                                   for x in lst[i + 1:k]):
                lst.insert(i + 1, lst.pop(k))
                k = i + 1
                lst[k].text = "%s = %s;" % (s.group(1), _DEF.match(lst[i].text).group(2))
                del lst[i]
        ch = True
    return ch


def tests(u):
    """A load compared with constants twice or more in one condition and read nowhere else: read in each comparison
    (`p->h <= 0 || p->h > 4`)."""
    ch = False

    def put(cond, t, e):
        c = len(re.findall(r"\b%s\b" % t, cond))
        k = len(re.findall(r"(?<![\w)])%s (?:[<>]=?|[!=]=) \(int\)\(?-?\d+" % t, cond))
        if c < 2 or c != k or _count(u, t) != c + 1:
            return None
        return re.sub(r"\b%s\b" % t, lambda _m: "(int)" + e, cond)
    for lst, _i, n, _p in list(walk_nodes(u.body)):
        if n.kind != "if" or CALL.search(n.cond):
            continue
        for m in list(re.finditer(r"\((t\d+) = ", n.cond)):       # `(t = load, (.. t .. t ..))`
            o = n.cond.find(m.group(0))
            q = degoto._pend(n.cond, o)
            rest = n.cond[o + len(m.group(0)):q]
            d, k = 0, 0
            while k < len(rest) and not (rest[k] == "," and d == 0):
                d += (rest[k] == "(") - (rest[k] == ")")
                k += 1
            e = _load(rest[:k])
            x = e and rest[k:k + 2] == ", " and not re.search(r" = ", rest[k:]) and put(rest[k + 2:], m.group(1), e)
            if x:
                n.cond = n.cond[:o] + "(" + x + n.cond[q:]
                ch = True
        j = degoto._idx(lst, n) - 1
        m = j >= 0 and lst[j].kind == "stmt" and _DEF.match(lst[j].text)
        e = m and _load(m.group(2))
        x = e and not re.search(r"\bt\d+ = ", n.cond) and put(n.cond, m.group(1), e)
        if x:
            n.cond = x
            del lst[j]
            ch = True
    return ch


_STEP = re.compile(r"^\(?(?:\(int\))?\(?(t\d+)\)? (?:[-+|^&*]|<<|>>) .*$")


def steps(u, how="any"):
    """`t = q OP e;` after which q is not read: one variable stepped in place (keepadd, for any operand)."""
    ch, ints = False, _ints(u)
    for _round in range(40):
        after, defs = liveness(u)
        allt = "\n".join(degoto.emit(u.body))
        hit = None
        for t, e, n in defs:
            m = _STEP.match(core(e))
            if not m or t not in ints or CALL.search(e):
                continue
            q = m.group(1)
            if q == t or q not in ints or q in after[id(n)] or re.search(r"&\(?(?:%s|%s)\b" % (t, q), allt):
                continue
            if any(v == t and q in after[id(x)] or v == q and t in after[id(x)] for v, _e, x in defs):
                continue
            if re.search(r"(?:[(,] ?)(?:%s|%s) = " % (t, q), allt):
                continue
            nt, nq = sum(v == t for v, _e, _x in defs), sum(v == q for v, _e, _x in defs)
            if how == "both" and (nt < 2 or nq < 2) or how == "q" and nq < 2 or how == "t" and nt < 2 or \
                    how == "none" and (nt > 1 or nq > 1) or how == "either" and nt < 2 and nq < 2:
                continue
            if how == "chain":
                w = _op(e)
                if not w or w[0] == w[2] or not any(
                        (v == q or v == t and _op(z) and _op(z)[0] == t) and x is not n and _op(z) and
                        _op(z)[1:] == w[1:] for v, z, x in defs):
                    continue
            if how == "across" and (not _across(u, q, n, nt, nq) or re.search(r"[-+*/|&^>] (?:\(int\))?\(?-?\d+\)*$", core(e))):
                continue
            hit = (t, q)
            break
        if not hit:
            break
        _rename(u.body, {hit[0]: hit[1]})
        ch = True
    return ch


def _op(e):
    m = re.match(r"^\(?(?:\(int\))?\(?(t\d+)\)? ([-+]) (.*)$", core(e))
    return m and (m.group(1), m.group(2), core(m.group(3)))


def _across(u, q, n, nt, nq):
    """q is computed before a test of the same block that n, reading q, follows."""
    if nt > 1 or nq > 1:
        return False
    for lst, _i, x, _p in walk_nodes(u.body):
        if x is n:
            seen = False
            for y in reversed(lst[:degoto._idx(lst, n)]):
                if y.kind != "stmt":
                    seen = True
                elif re.match(r"^%s = " % q, y.text):
                    return seen
            return False
    return False




def apart(u):
    """`v = v + e; v = v - 2;` next to each other: the second after the plain statements that follow (branchform.accum:
    adjacent, c2 folds the two into one lea)."""
    ch = False
    for lst in {id(l): l for l, _i, _n, _p in walk_nodes(u.body)}.values():
        k = 0
        while k + 1 < len(lst):
            a, b = lst[k], lst[k + 1]
            m = a.kind == "stmt" and b.kind == "stmt" and _DEF.match(b.text)
            v = m and m.group(1)
            if v and re.match(r"^%s = \(int\)\(%s \+ " % (v, v), a.text) and \
                    re.match(r"^%s = \(int\)\(%s [-+] \(int\)\d+\);$" % (v, v), b.text):
                j = k + 2
                while j < len(lst) and lst[j].kind == "stmt" and not CALL.search(lst[j].text) and \
                        not re.search(r"\b%s\b" % v, lst[j].text):
                    j += 1
                if j > k + 2:
                    lst.insert(j - 1, lst.pop(k + 1))
                    ch = True
            k += 1
    return ch


def writeback(u):
    """`o->n = n; o->p = p;` of two stepped variables, the higher member first: the lower first in the source (c2's
    scheduler issues the one whose value is ready earlier: jpeg's INPUT_SYNC)."""
    ch = False
    st = {m.group(1) for _l, _i, n, _p in walk_nodes(u.body) if n.kind == "stmt"
          for m in [re.match(r"^(t\d+) = \(int\)\(\1 [-+] ", n.text)] if m}
    for lst in {id(l): l for l, _i, _n, _p in walk_nodes(u.body)}.values():
        for k in range(len(lst) - 1):
            a, b = (branchform._STORE.match(x.text) if x.kind == "stmt" else None for x in lst[k:k + 2])
            if a and b and a.group(2) == b.group(2) and int(a.group(3) or 0) > int(b.group(3) or 0) and \
                    core(a.group(4)) in st and core(b.group(4)) in st and core(a.group(4)) != core(b.group(4)):
                lst[k:k + 2] = [lst[k + 1], lst[k]]
                ch = True
    return ch


def _foldlast(t):
    """foldtmp.fold on the unit's own function alone (a name may be a parameter of another one)."""
    import foldtmp
    u = branchform.Unit(t)
    return u.head + foldtmp.fold(t[len(u.head):], "all")


def cursor(t):
    a = _tree(lambda u: steps(u, "both"))(t)
    if not a:
        return None
    for f in (_tree(lambda u: steps(u, "across")), _tree(lambda u: steps(u, "chain")), _tree(branchform.accum),
              _tree(apart), _tree(writeback), _foldlast):
        a = f(a) or a
    return a


_MEM = re.compile(r"\*\((?:volatile )?[\w ]+\*+\)|\bv_|\bg_|\bvq\d|\bo\d+\b|->|\bself\b.*\[")


def _pure(e):
    return not CALL.search(e) and not _MEM.search(e) and not re.search(r"&|\?|\w\(", re.sub(r"\((?:unsigned |signed )?\w+\)", "", e))


def again(u, least=2):
    """A value computed by the same expression in each arm before a join and used after it: cl's own common
    subexpression (it computes `p + n` where the first use of each path is), so written again at each use (007157e0)."""
    _a, defs = liveness(u)
    ints = _ints(u)
    by = {}
    for t, e, n in defs:
        by.setdefault(t, []).append((_DEF.match(n.text).group(2), n))
    allt = "\n".join(degoto.emit(u.body))
    fixed = lambda x: x in by and len(by[x]) == 1 or x not in by and re.match(r"a\d+$", x)

    def expand(e, depth=0):
        if not _pure(e) or depth > 4:
            return None
        ok = [True]

        def f(m):
            x = m.group(0)
            if not fixed(x):
                ok[0] = False
                return x
            if x in by:
                y = by[x][0][0]
                if _pure(y) and re.search(r"[-+*]|<<", re.sub(r"\(int\)", "", y)) and "/" not in y and ">>" not in y:
                    z = expand(y, depth + 1)
                    if z:
                        return "(%s)" % z
            return x
        r = re.sub(r"\\b[at]\\d+\\b".replace("\\\\", "\\"), f, e)
        return r if ok[0] else None
    ch = False
    for t, ds in by.items():
        if len(ds) < least or t not in ints or re.search(r"&\(?%s\b|[(,] ?%s = " % (t, t), allt):
            continue
        es = {expand(e) for e, _n in ds}
        if len(es) != 1 or None in es:
            continue
        e = core(es.pop())
        if not re.search(r"[-+*]", e):
            continue
        nodes = {id(n) for _e, n in ds}
        rx = re.compile(r"\b%s\b" % t)
        for _l, _i, n, _p in walk_nodes(u.body):
            if id(n) in nodes:
                continue
            for f in ("text", "cond"):
                if getattr(n, f):
                    setattr(n, f, rx.sub(lambda _m: "((int)(%s))" % e, getattr(n, f)))
        for _e, n in ds:
            _drop(u, n)
        for x in sorted(set(re.findall(r"\bt\d+\b", " ".join(e_ for e_, _n in ds)))):     # what only they read
            if x in ints and x in by and _pure(by[x][0][0]) and _count(u, x) == len(by[x]):
                for _e, n in by[x]:
                    _drop(u, n)
        ch = True
    return ch


def predicate(t):
    """The last parameter of an algorithm that only goes on, as the last argument of every function called: a predicate
    object passed by value (std::sort's helpers, `_Pr _Pred`: one empty or one-word class). cl pushes a class from its
    home, a number from the register it is kept in."""
    u = branchform.Unit(t)
    m = re.match(r"^(?:extern \"C\" )?(?:static )?[\w ]+ __cdecl FUN_[0-9a-f]{8}\((.*)\)$", u.sig)
    if not m or not re.match(r"^ ?int a\d+$", m.group(1).split(",")[-1]) or m.group(1).count(",") < 2:
        return None
    a = m.group(1).split(",")[-1].split()[-1]
    b = "\n".join(degoto.emit(u.body))
    calls = 0
    for c in re.finditer(r"(->)?\bFUN_[0-9a-f]{8}\(", b):
        x = branchform._split(b[c.end():degoto._pend(b, c.end() - 1)])
        if c.group(1) or core(x[-1]) != a:
            return None
        calls += 1
    if not calls or CALL.search(re.sub(r"\bFUN_[0-9a-f]{8}\(", "", b)) or len(re.findall(r"\b%s\b" % a, b)) != calls or \
            calls < 2 and not any(n.kind in ("do", "while", "for") for _l, _i, n, _p in walk_nodes(u.body)):
        return None
    sig = u.sig[:u.sig.rindex("int " + a)] + "il2c_dw " + a + ")"
    new = t[len(u.head):].replace(u.sig, sig, 1)
    new = re.sub(r"\(unsigned int\)\(\(int\)\(%s\)\)" % a, a, new)
    if len(re.findall(r"(?:, )%s\)" % a, new)) < calls:
        return None
    head = u.head
    for f in set(re.findall(r"\b(FUN_[0-9a-f]{8})\(", b)):
        head = re.sub(r"(\b%s\([^;\n]*?)unsigned int(\);)" % f, r"\1il2c_dw\2", head)
    return "struct il2c_dw { int x; };\n" + head + new


RULES = (cursor, _tree(again), predicate, _tree(shifts), _tree(maxs), _tree(tests))


def source(text):
    """Every rule in turn: the new text, or None when none applies."""
    out = text
    for f in RULES:
        try:
            x = f(out)
            if x and f is predicate:                     # (a sort_heap: the end pointer itself goes down)
                x = _tree(branchform.unreduce)(x) or x
        except Exception:
            continue
        out = x or out
    return out if out != text else None
