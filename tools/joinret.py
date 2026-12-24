"""One return for the ways out of a lifted function that return the same value.

cl copies a short tail (`return base + i * 12;` after a vector's insert) into each arm that reaches it, and the lift
writes what it sees: one return per copy. cl given those copies lays the arms out otherwise. join(text) undoes the copy:

    if (a) { if (b) { S; return E; } }        if (a && b) { S; } else { T; }
    T; return E;                       ->     return E;

Two returns are the same when their values are, with the temporaries of the straight run ahead of each written in.
Other returns stay where they are; a shape the arms cannot be joined in without a flag is left alone (None).
"""
import collections
import os
import textre as re
import degoto
from degoto import N

ASG = re.compile(r"^(t\d+) = (.+);$")
CASTS = re.compile(r"\((?:unsigned int|int|bool|unsigned char)\)")


class No(Exception):
    pass


def _pure(e):
    return "FUN_" not in e and "->" not in e and "__asm" not in e and "volatile" not in e and not re.search(r"[^=!<>]=[^=]", e) and \
        not re.search(r"\)\(\s*\)|il2c_|\bmem\w+\(", e)


def _tail(lst):
    """(indices of the statements that compute it and return, canonical value) of a list that ends in a return, else
    None. The scheduler mixes the arithmetic with an arm's last stores: a temporary that reads no memory is taken from
    above statements that are not the value's."""
    if not lst or lst[-1].kind != "ret":
        return None
    e = re.sub(r"^return\b\s*", "", lst[-1].text).rstrip(";").strip()
    own, mixed = {len(lst) - 1}, False
    if e and not _pure(e):
        return None
    for k in range(len(lst) - 2, -1, -1):
        s = lst[k]
        if s.kind != "stmt":
            break
        m = ASG.match(s.text)
        if not m or not re.search(r"\b%s\b" % m.group(1), e):
            mixed = True
            continue
        if not _pure(m.group(2)) or mixed and "*(" in m.group(2):
            break
        e = re.sub(r"\b%s\b" % m.group(1), lambda _m: "(" + m.group(2) + ")", e)
        own.add(k)
    c = CASTS.sub("", e)
    toks = re.findall(r"\w+|[-+*/%&|^~<>!=?:\[\].]", c)
    if not set("-/<>%?") & set(toks):
        toks = sorted(toks)
    return own, " ".join(toks)


def _walk(lst):
    for n in lst:
        yield n
        for sub in (n.then, n.els, n.body):
            if sub:
                yield from _walk(sub)
        for _h, b in n.parts or ():
            yield from _walk(b)


def _lists(lst):
    yield lst
    for n in lst:
        for sub in (n.then, n.els, n.body):
            if sub:
                yield from _lists(sub)
        for _h, b in n.parts or ():
            yield from _lists(b)


def _guard(n):
    """`if (c) return e;`: the arm is the return alone. c2 copies a return into a jump that goes to it, not behind a
    test that jumps over it: the source has that return there."""
    t = n.kind == "if" and not n.els and n.then and _tail(n.then)
    return bool(t) and len(t[0]) == len(n.then)


def _rets(lst, e):
    """Does a list hold a return of e to join (at any depth)?"""
    if (_tail(lst) or (0, None))[1] == e:
        return True
    for n in lst:
        if GUARDS[0] and _guard(n):
            continue
        for sub in [x for x in (n.then, n.els, n.body) if x] + [b for _h, b in n.parts or ()]:
            if _rets(sub, e):
                return True
    return False


def _exits(lst):
    """Does every path through a list leave the function?"""
    if not lst:
        return False
    n = lst[-1]
    return n.kind == "ret" or n.kind == "if" and bool(n.els) and _exits(n.then) and _exits(n.els)


def _breaks(lst):
    """The `break`s of the loop a list is the body of, as (list, index)."""
    for k, n in enumerate(lst):
        if n.kind == "break":
            yield lst, k
        elif n.kind == "if":
            yield from _breaks(n.then or [])
            yield from _breaks(n.els or [])


def _conts(lst):
    return any(n.kind == "continue" or n.kind == "if" and (_conts(n.then or []) or _conts(n.els or [])) for n in lst)


def _join(lst, e):
    """lst falling through to the joined return: no return of e left in it."""
    t = _tail(lst)
    if t and t[1] == e:
        lst = [x for q, x in enumerate(lst) if q not in t[0]]
    elif lst and lst[-1].kind == "ret":
        pass
    out = []
    for k, n in enumerate(lst):
        rest = lst[k + 1:]
        kids = [x for x in (n.then, n.els, n.body) if x] + [b for _h, b in n.parts or ()]
        if not any(_rets(x, e) for x in kids):
            out.append(n)
            continue
        if n.kind == "do" and n.cond.strip() == "0" and not rest and not _conts(n.body):
            body = list(n.body)
            for l, q in list(_breaks(body)):
                l[q:] = _END[0]                   # a break to the joined return: a copy of it
            return out + _join(body, e)
        if n.kind != "if":
            raise No("a return inside a %s" % n.kind)
        if not rest:
            return out + [N("if", cond=n.cond, then=_join(n.then, e), els=_join(n.els, e) if n.els else None)]
        if _exits(n.then):
            r = _join((n.els or []) + rest, e)
            return out + [N("if", cond=n.cond, then=_join(n.then, e), els=r or None)]
        if n.els and _exits(n.els):
            return out + [N("if", cond=n.cond, then=_join(n.then + rest, e), els=_join(n.els, e) or None)]
        if not n.els and len(n.then) == 1 and n.then[0].kind == "if" and not n.then[0].els:
            i = n.then[0]
            return out + _join([N("if", cond=degoto._and(n.cond, i.cond), then=i.then, els=None)] + rest, e)
        raise No("an arm that returns and falls through")
    return out


_END = [None]
GUARDS = [os.environ.get("L2C_GUARDRET", "1") == "1"]      # keep `if (c) return e;`


def join(text, void=False, trivial=True):
    """The unit with the equal returns of its functions joined, or None. void: `return;`s too; trivial: values that are
    one name or constant as well."""
    import copy
    lines, changed = text.split("\n"), False
    for s, a, b in reversed(degoto._bodies(lines)):
        decl, rest = degoto._decls_split(lines[a:b])
        try:
            lst = degoto.parse(rest)
        except degoto.Fail:
            continue
        isvoid = degoto._void(lines[s])
        if isvoid and (not lst or lst[-1].kind != "ret"):
            lst.append(N("ret", text="return;"))
        t = _tail(lst)
        if not t or any(n.kind in ("goto", "label", "swgoto") for n in _walk(lst)):
            continue
        n, e = t
        if isvoid and not void or not isvoid and not trivial and len([w for w in e.split() if w not in ("float", "double")]) < 3:
            continue
        if sum((_tail(l) or (0, None))[1] == e for l in _lists(lst)) < 2 or not any(
                _rets(sub, e) for x in lst if not (GUARDS[0] and _guard(x)) for sub in
                [y for y in (x.then, x.els, x.body) if y] + [b for _h, b in x.parts or ()]):
            continue
        # the joined value's inputs: a variable it reads and an arm sets is that arm's own value (the code had one
        # return of it): kept, as both arms leave it in the same variable
        end = [x for q, x in enumerate(lst) if q in n]
        _END[0] = end
        try:
            new = _join(copy.deepcopy(lst), e) + end
        except No:
            continue
        lines[a:b] = decl + degoto.emit(new)
        changed = True
    if not changed:
        return None
    out = "\n".join(lines)
    return out if out != text else None


# ---- `p = c ? f() : 0; p->use()`: the use, which c2 copied into the arm where p is 0

_NUL = re.compile(r"^(t\d+) = \((?:int|unsigned char)\)\(\((?:int|unsigned char)\)(\d+)\);$")
_TOK = re.compile(r"\w+|[^\s\w]")


def _toks(line):
    return [t for t in _TOK.findall(CASTS.sub("", line)) if t not in "()"]


def _unify(a, r, zero, k="0"):
    """Are the lines a (the arm that has the value) and r (the one that has 0) the same but for the temporaries' names?
    -> the variable of a that r's zero is, else None."""
    if len(a) != len(r):
        return None
    m, zeros, x = {}, {zero}, None
    for la, lr in zip(a, r):
        ta, tr = _toks(la), _toks(lr)
        if len(ta) != len(tr):
            return None
        for p, q in zip(ta, tr):
            if p == q and not re.match(r"t\d+$", p):
                continue
            if re.match(r"il2c_vc\d+$", p) and re.match(r"il2c_vc\d+$", q):
                continue
            if q in zeros and p == k:
                continue
            if not (re.match(r"t\d+$", p) and re.match(r"t\d+$", q)) or m.setdefault(q, p) != p:
                return None
            if q == zero:
                x = p
        c = re.match(r"^\s*(t\d+) = \(int\)\((t\d+)\);$", lr)
        if c and c.group(2) in zeros:
            zeros.add(c.group(1))
    return x


def null_arm(text):
    """if (c) { A; T(x); } z = 0; T(z);  ->  if (c) { A; } else { x = 0; } T(x);"""
    import copy
    lines, changed = text.split("\n"), False
    for s, a, b in reversed(degoto._bodies(lines)):
        decl, rest = degoto._decls_split(lines[a:b])
        try:
            lst = degoto.parse(rest)
        except degoto.Fail:
            continue
        isvoid = degoto._void(lines[s])
        again = True
        while again:
            again = False
            for l in list(_lists(lst)):
                for k, n in enumerate(l):
                    if n.kind != "if" or n.els or not n.then or k + 1 >= len(l):
                        continue
                    z = _NUL.match(l[k + 1].text or "") if l[k + 1].kind == "stmt" else None
                    if not z:
                        continue
                    A, R, cond = list(n.then), l[k + 2:], n.cond
                    # if (c) { a; if (d) { .. } }: the inner arm, under `c && (a, d)`
                    while A and A[-1].kind == "if" and not A[-1].els and all(
                            y.kind == "stmt" and re.match(r"t\d+ = [^;]*;$", y.text) for y in A[:-1]):
                        pre = "".join(y.text[:-1] + ", " for y in A[:-1])
                        cond = "%s && %s" % (cond, "(%s%s)" % (pre, A[-1].cond))
                        A = list(A[-1].then)
                    if not A:
                        continue
                    ret = None
                    if A[-1].kind != "ret":
                        continue
                    if R and R[-1].kind == "ret":
                        ret, R = [R[-1]], R[:-1]
                    elif not isvoid or A[-1].text != "return;":
                        continue
                    la = lambda q: degoto.emit(q)
                    ar = A[-1]
                    A = A[:-1]
                    ok = False
                    for q in range(len(A) - 1, -1, -1):
                        T = A[q:] + ([ar] if ret else [])
                        x = _unify(la(T), la(R + (ret or [])), z.group(1), z.group(2))
                        if x:
                            ok = True
                            break
                    if not ok or not q or not any(re.match(r"%s = " % x, y.text or "") for y in _walk(A[:q])):
                        continue
                    new = [N("if", cond=cond, then=A[:q], els=[N("stmt", text="%s = (int)((int)%s);" % (x, z.group(2)))])] + A[q:]
                    l[k:] = new + ([ar] if ret else [])
                    changed = again = True
                    break
                if again:
                    break
        lines[a:b] = decl + degoto.emit(lst)
    return "\n".join(lines) if changed else None
